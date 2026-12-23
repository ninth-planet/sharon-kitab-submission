#!/usr/bin/env bash
# np-guard: Ninth Planet production-write guard for Claude Code (PreToolUse, matcher Bash).
#
# Exit 2 blocks the tool call and returns the message to Claude. Exit 0 lets the normal permission
# flow (settings deny/ask rules, then the user) decide. The hook is registered with
# onFailure: "block" (Claude Code 2.1.295+), so a crash, a timeout or any other exit code blocks the
# command too: every path below ends in exit 0 or exit 2 on purpose.
#
# Two layers, and a command is blocked if either one blocks it:
#   1. A shell-aware check in python3 (present on macOS with the Xcode tools, on Linux and in cloud
#      sessions). It splits the command the way the shell does and catches writes that plain text
#      matching cannot see: a bare `git push` while main is checked out, HTTP writes, wrappers such
#      as sudo, env and npx, nested commands (also inside $((...)) and unquoted heredoc bodies), the
#      .sh scripts it is asked to run or source, and, in a repository with a workflow that runs on
#      tag pushes, a pushed tag or a GitHub release. For that it reads .github/workflows and runs
#      read-only `git symbolic-ref`, `git rev-parse` and `git show-ref`; it never writes.
#   2. Text checks, which always run (with or without python3). They match blocked phrases anywhere
#      in the command. When the python layer finds a line inert, they read a copy of it in which
#      quoted text is blanked (see "mention masking" below): the line uses only programs that
#      never run their arguments (grep, echo, git commit, gh pr create, ...) and commit-and-PR steps
#      written in plain words that cannot read them (git add/push, npm test, ...), with no wrapper, no
#      file write and no option that runs a program, it parses cleanly and it is at most 64 KiB.
#      So `grep -n 'fn:deploy' tools/manage.mjs` and a commit message that names `supabase db push`
#      pass, and `echo 'supabase db push' | bash` stays blocked. Without python3 the text checks
#      read the whole command, as before.
#
# Known limits (GitHub rulesets and the settings deny rules stay the backstop): commands assembled
# at run time ($cmd, aliases and shell functions, including those in Claude Code's shell snapshot),
# scripts in other languages that make HTTP calls themselves, npm/make targets whose contents the
# guard cannot see, files that an earlier command in the line changes without the guard modelling it
# (git checkout, a build step: an existing script is read as it is when the command is checked),
# tags that git pushes because of its configuration (push.followTags, a remote's push refspecs),
# and tag patterns, which are not parsed: in a repository with a tag-triggered workflow every tag
# push is blocked.
set -u
input="$(cat 2>/dev/null || true)"

block() {
  printf 'np-guard blocked this command: %s.\nIt is a production write (or a default-branch push) under the Ninth Planet org rules: it needs the owner'"'"'s go and a record first. Prepare the change, verify it, and stop at the point where the owner runs it.\n' "$1" >&2
  exit 2
}

# A file the command runs or reads its options from could not be read before it runs (not found while an
# earlier command in the line may create it, known only at run time, not a regular file, too large).
block_unchecked() {
  printf 'np-guard could not check this command: %s.\nThe guard reads every script, startup file and config file a command runs before it runs, and blocks what it cannot read. Run the step that creates or locates the file as its own command first, then run the rest in a second command so the guard can read the file.\n' "$1" >&2
  exit 2
}

IFS= read -r -d '' NP_GUARD_PY <<'NP_GUARD_PY_END' || true
import fnmatch, glob, json, os, re, subprocess, sys, unicodedata, urllib.parse

DEFAULT_BRANCHES = ("main", "master")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
MAX_DEPTH = 5           # nested commands (substitutions, shells, scripts) the checks follow
MAX_NEST = 25           # nested quotes and expansions the parser follows
MAX_SCRIPT_BYTES = 256 * 1024
MAX_MASK_BYTES = 64 * 1024
GIT_PATH = re.compile(r"(^|[^A-Za-z0-9_.-])\.git(/|$)")
BY_NAME = "push the branch by name instead (git push -u origin <branch>)"
UNCHECKED = "CANNOT_CHECK:"  # reason prefix: a file the command reads could not be checked (own message)
META = " \t\n;&|()<>"
HEX = "0123456789abcdefABCDEF"
STDIN_PATHS = {"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
ANSI = {"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
        "f": "\f", "v": "\v", "r": "\r", "?": "?"}


def new_info():
    return {"comments": [], "anomalies": [], "deep": False}


def deep(info):
    if not info["deep"]:
        info["deep"] = True
        info["anomalies"].append("nested too deeply")


def cont(text, k, n):
    """The first index at or after k that does not start a backslash-newline pair (bash drops those)."""
    while k + 1 < n and text[k] == "\\" and text[k + 1] == "\n":
        k += 2
    return k


def ansi_c(text, k, n):
    """Decode the body of $'...' that starts at k (just past $'), the way bash does. Returns (value, index of
    the closing quote, or n). Bash ends the value at a NUL byte."""
    out, stop = [], False
    while k < n and text[k] != "'":
        ch = text[k]
        if ch != "\\" or k + 1 >= n:
            c, k = ch, k + 1
        else:
            e = text[k + 1]
            k += 2
            if e in "01234567":
                j = k - 1
                while k < n and k < j + 3 and text[k] in "01234567":
                    k += 1
                c = chr(int(text[j:k], 8) & 0xFF)
            elif e in "xuU":
                j = k
                while k < n and k < j + {"x": 2, "u": 4, "U": 8}[e] and text[k] in HEX:
                    k += 1
                c = chr(min(int(text[j:k], 16), 0x10FFFF)) if k > j else "\\" + e
            elif e == "c" and k < n:
                c, k = chr(ord(text[k]) & 0x1F), k + 1
            else:
                c = ANSI.get(e, "\\" + e)
        if c == "\0":
            stop = True
        if not stop:
            out.append(c)
    return "".join(out), k


def backtick_body(raw, dq=False):
    """The command text of `...`: bash drops a backslash before $, ` and \\ (and before " inside double
    quotes), and a backslash-newline pair."""
    keep = '$`\\"\n' if dq else '$`\\\n'
    out, k, n = [], 0, len(raw)
    while k < n:
        if raw[k] == "\\" and k + 1 < n and raw[k + 1] in keep:
            if raw[k + 1] != "\n":
                out.append(raw[k + 1])
            k += 2
        else:
            out.append(raw[k])
            k += 1
    return "".join(out)


def close_backtick(text, j, info, end=None):
    n = len(text) if end is None else end
    k = j
    while k < n and text[k] != "`":
        k += 2 if text[k] == "\\" else 1
    if k >= n:
        info["anomalies"].append("unclosed backtick")
        return n
    return k


def skip_dquote(text, k, n, info, depth):
    """k is just past an opening double quote: the index just past the closing one (n when unterminated)."""
    while k < n and not info["deep"]:
        ch = text[k]
        if ch == '"':
            return k + 1
        if ch == "\\":
            k += 2
        elif ch == "`":
            k = close_backtick(text, k + 1, info, n) + 1
        elif ch == "$":
            e = dollar_end(text, k, n, info, depth, dq=True)
            k = k + 1 if e is None else e
        else:
            k += 1
    info["anomalies"].append("unterminated double quote")
    return n


def dollar_end(text, k, n, info, depth, dq=False):
    """For a $ at k: the index just past $(...), $((...)), ${...}, $[...] or (outside double quotes) $'...',
    or None for a plain $."""
    if depth > MAX_NEST or info["deep"]:
        deep(info)
        return n
    j = cont(text, k + 1, n)
    q = text[j:j + 1]
    if q == "(":
        if text[j + 1:j + 2] == "(":
            e = arith_end(text, j, n, info, depth)
            if e is not None:
                return e + 1
        return close_paren(text, j + 1, info, n, depth=depth + 1) + 1
    if q == "{":
        return close_brace(text, j + 1, info, n, depth + 1) + 1
    if q == "[":
        return close_bracket(text, j + 1, info, n, depth + 1) + 1
    if q == "'" and not dq:
        _v, e = ansi_c(text, j + 1, n)
        if e >= n:
            info["anomalies"].append("unterminated $' quote")
            return n
        return e + 1
    return None


def arith_end(text, j, n, info, depth):
    """For `((` at j: the index of the second closing paren when bash reads it as arithmetic (the paren that
    closes the inner `(` is directly followed by `)`), else None. `$((cmd); cmd)` is a command substitution."""
    trial = new_info()
    e = close_paren(text, j + 2, trial, n, comments=False, depth=depth + 1)
    if trial["deep"]:
        deep(info)  # give up on the rest of the text (the checks block it) instead of trying both readings
        return n - 1
    if e + 1 < n and text[e + 1] == ")":
        info["anomalies"].extend(trial["anomalies"])
        return e + 1
    return None


def close_brace(text, j, info, end=None, depth=0, opener="{", closer="}"):
    """Index of the closer of ${ (or $[ with opener [ and closer ]); j is just past the opener. Nested
    braces, quotes (bash pairs single quotes here even inside double quotes) and expansions are respected;
    # is no comment and blanks do not end it."""
    n = len(text) if end is None else end
    if depth > MAX_NEST:
        deep(info)
        return n
    level, k = 1, j
    while k < n:
        if info["deep"]:
            return n
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "'":
            e = text.find("'", k + 1, n)
            if e < 0:
                break
            k = e + 1
            continue
        if ch == '"':
            k = skip_dquote(text, k + 1, n, info, depth + 1)
            continue
        if ch == "`":
            k = close_backtick(text, k + 1, info, n) + 1
            continue
        if ch == "$":
            e = dollar_end(text, k, n, info, depth + 1)
            if e is not None:
                k = e
                continue
        if ch == opener:
            level += 1
        elif ch == closer:
            level -= 1
            if level == 0:
                return k
        k += 1
    info["anomalies"].append("unclosed $" + opener)
    return n


def close_bracket(text, j, info, end=None, depth=0):
    return close_brace(text, j, info, end, depth, "[", "]")


def body_lines(text, k, n, quoted):
    """Yield (start, end, line, next) for the lines of a heredoc body from k. When the delimiter is unquoted,
    bash joins a line that ends in an odd number of backslashes with the next one."""
    while k < n:
        e = text.find("\n", k, n)
        e = n if e < 0 else e
        line = text[k:e]
        while not quoted and e < n and (len(line) - len(line.rstrip("\\"))) % 2 == 1:
            f = text.find("\n", e + 1, n)
            f = n if f < 0 else f
            line = line[:-1] + text[e + 1:f]
            e = f
        yield k, e, line, e + 1
        k = e + 1


def sub_heredoc(text, k, delim, strip, quoted, n, info):
    """Skip a heredoc body inside $(...): the index just past its delimiter line, or the index of the close
    paren on a body line that starts with the delimiter (bash 5.2 ends the substitution there)."""
    for start, _e, line, nxt in body_lines(text, k, n, quoted):
        cmp_line = line.lstrip("\t") if strip else line
        if cmp_line == delim:
            return min(nxt, n)
        if cmp_line.startswith(delim):
            info["anomalies"].append("heredoc body line starts with its delimiter")
            rest = cmp_line[len(delim):]
            if rest.lstrip(" \t").startswith(")") and line == text[start:start + len(line)]:
                return start + (len(line) - len(cmp_line)) + len(delim) + (len(rest) - len(rest.lstrip(" \t")))
    info["anomalies"].append("unterminated heredoc in substitution")
    return n


def heredoc_body(text, i, delim, strip, quoted, end):
    """Read a heredoc body that starts at index i (the line after the operator). Returns (start, stop, next,
    found, body): the raw body is text[start:stop] without its last newline, next is the index just past the
    delimiter line, and body is what bash feeds the command (joined lines for an unquoted delimiter)."""
    start, stop, out = i, i, []
    for _s, e, line, nxt in body_lines(text, i, end, quoted):
        cmp_line = line.lstrip("\t") if strip else line
        if cmp_line == delim:
            return start, stop, min(nxt, end), True, "\n".join(out)
        out.append(cmp_line)
        stop = e
    return start, stop, end, False, "\n".join(out)


def word_part_end(text, k, end, info, depth):
    """The index just past the expansion at k inside a heredoc delimiter word ($(...), ${...}, `...`)."""
    if text[k] == "`":
        return close_backtick(text, k + 1, info, end) + 1
    e = dollar_end(text, k, end, info, depth, dq=True)
    return k + 1 if e is None else e


def heredoc_op(text, k, end, info=None, depth=0):
    """Parse the delimiter word of a heredoc; k is just past `<<`. Returns (delimiter, strip_tabs, quoted,
    index after the word, ok). The delimiter is the word after quote removal (escapes inside double quotes
    and $'...' processed, $(...) and ${...} kept as written), which is what bash compares body lines with;
    quoted is True when any part of the word is quoted (bash then reads the body literally)."""
    info = new_info() if info is None else info
    strip = False
    if k < end and text[k] == "-":
        strip, k = True, k + 1
    while k < end and text[k] in " \t":
        k += 1
    delim, quoted, ok = [], False, True
    while k < end and text[k] not in META:
        ch = text[k]
        if ch == "\\":
            if text[k + 1:k + 2] != "\n":
                quoted = True
                delim.append(text[k + 1:k + 2])
            k += 2
        elif ch == "'":
            quoted = True
            e = text.find("'", k + 1, end)
            if e < 0:
                ok, e = False, end
            delim.append(text[k + 1:e])
            k = e + 1
        elif ch == '"' or (ch == "$" and text[k + 1:k + 2] == '"'):
            quoted = True
            k += 2 if ch == "$" else 1
            while k < end and text[k] != '"':
                if text[k] == "\\" and k + 1 < end and text[k + 1] in '$`"\\\n':
                    if text[k + 1] != "\n":
                        delim.append(text[k + 1])
                    k += 2
                elif text[k] in "$`":
                    e = word_part_end(text, k, end, info, depth)
                    delim.append(text[k:e])
                    k = e
                else:
                    delim.append(text[k])
                    k += 1
            if k >= end:
                ok = False
            k += 1
        elif ch == "$" and text[k + 1:k + 2] == "'":
            quoted = True
            val, e = ansi_c(text, k + 2, end)
            if e >= end:
                ok = False
            delim.append(val)
            k = e + 1
        elif ch in "$`":
            e = word_part_end(text, k, end, info, depth)
            delim.append(text[k:e])
            k = e
        else:
            delim.append(ch)
            k += 1
    d = "".join(delim)
    return d, strip, quoted, min(k, end), ok and d != ""


def close_paren(text, j, info, end=None, comments=True, depth=0):
    """Index of the ) that closes the ( just before j, or end (len(text)) with an anomaly when there is none.
    Quotes, expansions, comments, heredoc bodies, arithmetic and extglob groups are respected; bash 5.2 also
    ends a heredoc body inside $(...) at a line that starts with the delimiter and a close paren."""
    n = len(text) if end is None else end
    if depth > MAX_NEST:
        deep(info)
        return n
    level, k = 1, j
    pending = []  # heredocs opened on the current line: (delimiter, strip_tabs, quoted)
    while k < n:
        if info["deep"]:
            return n
        ch = text[k]
        if ch == "\n" and pending:
            k += 1
            for delim, strip, quoted in pending:
                k = sub_heredoc(text, k, delim, strip, quoted, n, info)
            pending = []
            continue
        if ch == "\\":
            k += 2
            continue
        start = k == j or text[k - 1] in META
        if ch == "#" and comments and start:
            e = text.find("\n", k, n)
            k = n if e < 0 else e
            continue
        if text.startswith("<<<", k):
            k += 3  # a here-string, not a heredoc
            continue
        if text.startswith("<<", k):
            delim, strip, quoted, k, ok = heredoc_op(text, k + 2, n, info, depth + 1)
            if not ok:
                info["anomalies"].append("heredoc without a delimiter in substitution")
                return n
            pending.append((delim, strip, quoted))
            continue
        if ch == "(" and start and text[k + 1:k + 2] == "(":
            e = arith_end(text, k, n, info, depth)
            if e is not None:
                k = e + 1
                continue
        if ch == "(" and k > j and text[k - 1] in "?*+@!" and (k - 1 == j or text[k - 2] not in "$<>="):
            k = close_paren(text, k + 1, info, n, comments=False, depth=depth + 1) + 1  # an extglob group
            continue
        if ch == "$":
            e = dollar_end(text, k, n, info, depth)
            if e is not None:
                k = e
                continue
        if ch == "'":
            e = text.find("'", k + 1, n)
            if e < 0:
                info["anomalies"].append("unterminated quote in substitution")
                return n
            k = e + 1
            continue
        if ch == '"':
            k = skip_dquote(text, k + 1, n, info, depth + 1)
            continue
        if ch == "`":
            k = close_backtick(text, k + 1, info, n) + 1
            continue
        if ch == "(":
            level += 1
        elif ch == ")":
            level -= 1
            if level == 0:
                return k
        k += 1
    info["anomalies"].append("unclosed parenthesis")
    return n


def body_subs(text, a, b, info, nested, owner, depth=0):
    """Add to nested, as (text, owner), the command substitutions bash may run when it expands text[a:b]: an
    unquoted heredoc body, an arithmetic expression, the inside of ${...}, $[...] or an extglob group, or a
    value that bash may evaluate again (test -v, let, unset and arithmetic read array subscripts). Quotes are
    not honoured, so every $(...) and `...` counts."""
    if depth > MAX_NEST:
        deep(info)
        return
    k = a
    while k < b and not info["deep"]:
        ch = text[k]
        if ch == "\\":
            k += 2
        elif ch == "$":
            j = cont(text, k + 1, b)
            e = arith_end(text, j, b, info, depth) if text[j:j + 2] == "((" else None
            if e is not None:
                body_subs(text, j + 2, e - 1, info, nested, owner, depth + 1)
                k = e + 1
            elif text[j:j + 1] == "(":
                e = close_paren(text, j + 1, info, b, depth=depth + 1)
                nested.append((text[j + 1:e], owner))
                k = e + 1
            elif text[j:j + 1] in ("{", "["):
                e = close_brace(text, j + 1, info, b, depth + 1, text[j], "}" if text[j] == "{" else "]")
                body_subs(text, j + 1, e, info, nested, owner, depth + 1)
                k = e + 1
            else:
                k += 1
        elif ch == "`":
            e = close_backtick(text, k + 1, info, b)
            nested.append((backtick_body(text[k + 1:e]), owner))
            k = e + 1
        else:
            k += 1


TOPLEVEL_SUB = re.compile(r"[ \t]*git[ \t]+rev-parse[ \t]+--show-toplevel[ \t]*")


def sub_mark(body):
    """The placeholder a command substitution leaves in a word: \0, or \0\1 when it is literally
    `git rev-parse --show-toplevel` (the one substitution Guard.resolve knows the value of)."""
    return "\0\x01" if TOPLEVEL_SUB.fullmatch(body) else "\0"


def scan(text):
    """Split shell text into simple commands, the way bash would.

    Returns (commands, nested, info). Each command is a dict with "words" (unquoted arguments), "spans"
    ([start, end) of each word in text, quotes included), "flags" (per word: whether it holds an expansion
    that can run code other than $(...), and the [start, end) of the text of each $(...) in it), "braces"
    (per word: whether it holds an unquoted brace), "sep" and "end" (the separators before and after it),
    "depth" (the subshells it runs in), "heredocs" (bodies fed to it, as bash reads them), "heredoc_spans",
    "heredoc_literal" (the delimiter was quoted, so the body is not expanded), "herestrings", "redirs"
    ((operator, target) for each redirection with a target word) and "psubs" (the text of each <(...) and
    >(...) in it). nested holds (text, index of the command it belongs to) for every $(...), `...`, <(...)
    and >(...), also inside $((...)), ((...)), $[...], ${...}, extglob groups and unquoted heredoc bodies:
    bash runs them as commands of their own. info holds "comments" (spans), "anomalies" (unterminated quotes,
    parentheses, backticks or heredocs and other parses the scanner is unsure of: the text is then never
    masked) and "deep" (nesting past MAX_NEST, which the checks block).
    """
    commands, nested = [], []
    words, spans, flags, braces, word = [], [], [], [], None
    heredocs, heredoc_spans, heredoc_literal, herestrings, redirs, psubs = [], [], [], [], [], []
    pending = []  # (delimiter, strip_tabs, quoted, index of the command it feeds)
    state = {"sep": "", "skip_next": False, "herestring_next": False, "redir_op": None, "risky": False,
             "subs": [], "brace": False, "last": None, "pdepth": 0, "cdepth": 0, "hd": False,
             "glob": False, "qg": set(), "ug": set()}
    info = new_info()
    pos = {"start": 0, "end": 0}
    n, i = len(text), 0

    def sub(t):
        nested.append((t, len(commands)))

    def end_word():
        nonlocal word
        if isinstance(word, list):
            word = "".join(word)
        if word is not None:
            if state["skip_next"]:
                state["skip_next"] = False
                redirs.append((state["redir_op"], word))
            elif state["herestring_next"]:
                state["herestring_next"] = False
                herestrings.append(word)
            else:
                words.append(word)
                spans.append((pos["start"], pos["end"]))
                flags.append((state["risky"], tuple(state["subs"])))
                braces.append(state["brace"])
                if state["glob"]:
                    state["ug"].add(word)
                elif any(ch in word for ch in "*?["):
                    state["qg"].add(word)  # pattern characters only inside quotes: bash never expands them
            word = None
        state["risky"], state["subs"], state["brace"], state["last"], state["glob"] = False, [], False, None, False

    def end_command(sep):
        nonlocal words, spans, flags, braces, heredocs, heredoc_spans, heredoc_literal, herestrings, redirs, psubs
        end_word()
        if words or heredocs or herestrings or redirs or state["hd"]:
            commands.append({"words": words, "spans": spans, "flags": flags, "braces": braces, "sep": state["sep"],
                             "end": sep, "depth": state["cdepth"], "heredocs": heredocs, "heredoc_spans": heredoc_spans,
                             "heredoc_literal": heredoc_literal, "herestrings": herestrings, "redirs": redirs,
                             "psubs": psubs, "quoted_globs": frozenset(state["qg"] - state["ug"])})
            state["sep"] = sep
        elif not (sep == "\n" and state["sep"] in ("|", "&&", "||")):
            state["sep"] = sep  # a newline (or a comment line) after | && || continues the same list
        words, spans, flags, braces, heredocs, heredoc_spans, heredoc_literal, herestrings, redirs, psubs = \
            [], [], [], [], [], [], [], [], [], []
        state["hd"], state["qg"], state["ug"] = False, set(), set()
        if sep == "(":
            state["pdepth"] += 1
        elif sep == ")":
            state["pdepth"] = max(0, state["pdepth"] - 1)
        state["cdepth"] = state["pdepth"]

    def add(s):
        nonlocal word
        if word is None:
            word = [s]
        elif isinstance(word, list):
            word.append(s)
        else:
            word = [word, s]

    memo = {}

    def arith_cmd(k):
        if k not in memo:
            memo[k] = arith_end(text, k, n, info, 0)
        return memo[k]

    def region(a, b, start, stop):
        """Add text[a:b] (an expansion bash reads as one piece) to the word, with the substitutions inside
        text[start:stop]."""
        body_subs(text, start, stop, info, nested, len(commands), 1)
        state["risky"] = True
        add(text[a:b])

    def dquote(i):
        """i is just past an opening double quote: add the word part, return the index past the closing one."""
        buf = []
        while i < n and text[i] != '"':
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                if text[i + 1] in '$`"\\':
                    buf.append(text[i + 1])
                elif text[i + 1] != "\n":
                    buf.append(ch + text[i + 1])
                i += 2
            elif ch == "$":
                j = cont(text, i + 1, n)
                e = arith_end(text, j, n, info, 0) if text[j:j + 2] == "((" else None
                if e is not None:
                    body_subs(text, j + 2, e - 1, info, nested, len(commands), 1)
                    state["risky"] = True
                    buf.append(text[i:e + 1])
                    i = e + 1
                elif text[j:j + 1] == "(":
                    e = close_paren(text, j + 1, info, n)
                    sub(text[j + 1:e])
                    state["subs"].append((j + 1, e))
                    buf.append(sub_mark(text[j + 1:e]))
                    i = e + 1
                elif text[j:j + 1] in ("{", "["):
                    e = close_brace(text, j + 1, info, n, 1, text[j], "}" if text[j] == "{" else "]")
                    body_subs(text, j + 1, e, info, nested, len(commands), 1)
                    state["risky"] = True
                    buf.append(text[i:e + 1])
                    i = e + 1
                else:
                    buf.append(ch)
                    i += 1
            elif ch == "`":
                e = close_backtick(text, i + 1, info)
                sub(backtick_body(text[i + 1:e], dq=True))
                state["risky"] = True
                buf.append("\0")
                i = e + 1
            else:
                buf.append(ch)
                i += 1
        if i >= n:
            info["anomalies"].append("unterminated double quote")
        add("".join(buf))
        state["last"] = None
        return i + 1

    while i < n:
        if info["deep"]:
            break
        if word is None:
            pos["start"] = i
        else:
            pos["end"] = i
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c in " \t":
            end_word()
            i += 1
        elif c == "\\":
            if nxt != "\n":
                add(nxt)
                state["last"] = None
            i += 2
        elif c == "#" and word is None:
            e = text.find("\n", i)
            e = n if e < 0 else e
            info["comments"].append((i, e))
            i = e
        elif c == "'":
            e = text.find("'", i + 1)
            if e < 0:
                info["anomalies"].append("unterminated single quote")
                e = n
            add(text[i + 1:e])
            state["last"] = None
            i = e + 1
        elif c == '"':
            i = dquote(i + 1)
        elif c == "$":
            j = cont(text, i + 1, n)
            q = text[j:j + 1]
            e = arith_end(text, j, n, info, 0) if text[j:j + 2] == "((" else None
            if q == "'":
                val, e = ansi_c(text, j + 1, n)
                if e >= n:
                    info["anomalies"].append("unterminated $' quote")
                add(val)
                state["last"] = None
                i = e + 1
            elif q == '"':
                i = dquote(j + 1)  # $"..." is a double-quoted string
            elif e is not None:
                region(i, e + 1, j + 2, e - 1)
                i = e + 1
            elif q == "(":
                e = close_paren(text, j + 1, info, n)
                sub(text[j + 1:e])
                state["subs"].append((j + 1, e))
                add(sub_mark(text[j + 1:e]))
                i = e + 1
            elif q in ("{", "["):
                e = close_brace(text, j + 1, info, n, 1, q, "}" if q == "{" else "]")
                region(i, e + 1, j + 1, e)
                i = e + 1
            else:
                add(c)
                state["last"] = c
                i += 1
        elif c == "`":
            e = close_backtick(text, i + 1, info)
            sub(backtick_body(text[i + 1:e]))
            state["risky"] = True
            add("\0")
            i = e + 1
        elif c in "<>" and nxt == "(":
            e = close_paren(text, i + 2, info, n)
            sub(text[i + 2:e])
            psubs.append(text[i + 2:e])
            state["risky"] = True
            add("\0")
            i = e + 1
        elif c == "(" and nxt == "(" and word is None and arith_cmd(i) is not None:
            e = arith_cmd(i)  # the arithmetic command ((...)): # inside is no comment
            region(i, e + 1, i + 2, e - 1)
            i = e + 1
        elif c == "(" and word is not None and state["last"] in ("?", "*", "+", "@", "!"):
            e = close_paren(text, i + 1, info, n, comments=False, depth=1)  # an extglob group
            if state["last"] == "!":
                sub(text[i + 1:e])  # without extglob, bash runs !(...) as a negated subshell
            region(i, e + 1, i + 1, e)
            state["last"] = None
            i = e + 1
        elif c == "<" and text[i:i + 3] == "<<<":
            end_word()
            state["herestring_next"] = True
            i += 3
        elif c == "<" and nxt == "<":
            end_word()
            delim, strip, quoted, i, ok = heredoc_op(text, i + 2, n, info)
            if not ok:
                info["anomalies"].append("heredoc without a delimiter")
            pending.append((delim, strip, quoted, len(commands)))
            state["hd"] = True
        elif c in "<>" or (c == "&" and nxt == ">"):
            # A redirection: an fd number before it is not an argument, the word after it is a file.
            if isinstance(word, list):
                word = "".join(word)
            if word is not None and word.isdigit() and not state["skip_next"]:
                word = None
            end_word()
            op_start = i
            i += 1
            while i < n and text[i] in "<>&|":
                i += 1
            op = text[op_start:i]
            if op.endswith("&") and i < n and (text[i].isdigit() or text[i] == "-"):
                k = i
                while k < n and (text[k].isdigit() or text[k] == "-"):
                    k += 1
                if k >= n or text[k] in META:
                    i = k  # fd duplication such as 2>&1; `2>&1#x` is a redirection to the file 1#x
                    continue
            state["skip_next"] = True
            state["redir_op"] = op
        elif c in ";&|()\n":
            sep = c
            if c in "&|" and nxt == c:
                sep = c + c
                i += 1
            elif c == "|" and nxt == "&":
                sep = "|"
                i += 1
            elif c == ";" and nxt in (";", "&"):
                i += 1
            end_command(sep)
            i += 1
            if c == "\n" and pending:
                for delim, strip, quoted, idx in pending:
                    start, stop, i, found, body = heredoc_body(text, i, delim, strip, quoted, n)
                    if not found:
                        info["anomalies"].append("unterminated heredoc")
                    if not quoted:
                        body_subs(body, 0, len(body), info, nested, idx)
                    target = commands[idx] if idx < len(commands) else None
                    if target is not None:
                        target["heredocs"].append(body)
                        target["heredoc_spans"].append((start, stop))
                        target["heredoc_literal"].append(quoted)
                pending = []
        else:
            if c == "{":
                state["brace"] = True
            elif c in "*?[":
                state["glob"] = True
            add(c)
            state["last"] = c
            i += 1
    if word is not None:
        pos["end"] = min(i, n)
    end_command("")
    if pending:
        info["anomalies"].append("heredoc without body")
    return commands, nested, info


ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
KEYWORDS = {"!", "{", "}", "then", "do", "else", "elif", "if", "while", "until", "coproc", "fi", "done", "esac", "in"}
COMPOUND = {"{", "if", "while", "until", "for", "case", "select", "[["}
SUDO_VAL = {"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-T"}
XARGS_VAL = {"-n", "-P", "-L", "-s", "-d", "-E", "-a", "-R", "-S"}
NPX_VAL = {"-p", "--package", "--registry", "--cache", "--userconfig"}
TOOLS = {"supabase", "vercel", "wrangler", "git", "gh", "curl", "node", "fastlane"}
# Variables whose value a program runs as a command.
CMD_ENV = {"GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR",
           "GIT_ASKPASS", "SSH_ASKPASS", "GIT_PROXY_COMMAND", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "GH_PAGER",
           "GH_EDITOR", "BROWSER", "GH_BROWSER", "LESSOPEN", "LESSCLOSE", "PROMPT_COMMAND", "FCEDIT"}
# git configuration whose value git runs as a command (alias.*, include*, core.hooksPath are handled apart).
GIT_CMD_CONFIG = re.compile(r"^(core\.(pager|sshcommand|editor|fsmonitor|askpass|gitproxy|alternaterefscommand)|"
                            r"sequence\.editor|sendemail\.(.+\.)?(tocmd|cccmd|headercmd|smtpserver)|"
                            r"diff\.external|diff\..+\.(command|textconv)|merge\..+\.driver|"
                            r"filter\..+\.(clean|smudge|process)|credential\.(.+\.)?helper|gpg\.(.+\.)?program|"
                            r"pager\..+|uploadpack\.packobjectshook|remote\..+\.(receivepack|uploadpack)|"
                            r"interactive\.difffilter|(merge|diff)tool\..+\.(cmd|path)|web\.browser|"
                            r"browser\..+\.(cmd|path)|man\..+\.(cmd|path)|instaweb\..+)$")
PUSH_OPTS = ("--all", "--atomic", "--branches", "--delete", "--dry-run", "--exec", "--follow-tags", "--force",
             "--force-if-includes", "--force-with-lease", "--ipv4", "--ipv6", "--mirror", "--porcelain", "--progress",
             "--prune", "--push-option", "--quiet", "--receive-pack", "--recurse-submodules", "--repo",
             "--set-upstream", "--signed", "--tags", "--thin", "--verbose", "--verify")
TAG_TRIGGER = re.compile(r"(?m)(^[ \t]*|[{,][ \t]*)[\"']?tags(-ignore)?[\"']?[ \t]*:|refs/tags|ref_type|"
                         r"^[ \t]*[\"']?create[\"']?[ \t]*:|^[ \t]*[\"']?on[\"']?[ \t]*:[^\n#]*\bcreate\b")
RELEASE_TRIGGER = re.compile(r"(?m)^[ \t]*[\"']?release[\"']?[ \t]*:|^[ \t]*[\"']?on[\"']?[ \t]*:[^\n#]*\brelease\b|"
                             r"[{,][ \t]*[\"']release[\"'][ \t]*:")


def strip_version(name):
    if name.startswith("@"):
        at = name.find("@", 1)
        return name if at < 0 else name[:at]
    return name.split("@", 1)[0]


def base(word):
    b = word.replace("\\", "/").rsplit("/", 1)[-1]
    return b[:-4] if b.lower().endswith(".exe") else b


def unwrap(words, extra, meta=None):
    """Drop assignments, keywords and wrapper programs (sudo, env, npx, xargs, ...) before the real program.
    Strings that a wrapper itself runs as a command (env -S, npx -c) go into extra; meta collects the
    assignments ("assign"), a working directory a wrapper sets ("chdir"), and whether xargs or parallel feeds
    the program words from its input ("xargs", with the -I string in "replace")."""
    meta = {} if meta is None else meta
    assign = meta.setdefault("assign", {})
    w = list(words)
    changed = True
    while w and changed:
        changed = False
        while w and (ASSIGN.match(w[0]) or w[0] in KEYWORDS or w[0] == "time"):
            x = w.pop(0)
            if ASSIGN.match(x):
                name, _, value = x.partition("=")
                assign[name] = value
            elif x == "time" and w and w[0] == "-p":
                w.pop(0)
            elif x == "coproc" and len(w) > 1 and NAME.match(w[0]) and w[1] in COMPOUND:
                w.pop(0)  # coproc NAME { ...; }: NAME names the coprocess, it is not a program
            changed = True
        if not w:
            break
        p = base(w[0])
        if p in ("sudo", "doas"):
            w.pop(0)
            while w and w[0].startswith("-"):
                o = w.pop(0)
                if o in ("-D", "--chdir") and w:
                    meta["chdir"] = w.pop(0)
                elif o.startswith("--chdir="):
                    meta["chdir"] = o.split("=", 1)[1]
                elif o in SUDO_VAL and w:
                    w.pop(0)
                elif o == "--":
                    break
            changed = True
        elif p == "env":
            w.pop(0)
            while w and (w[0].startswith("-") or ASSIGN.match(w[0])):
                o = w.pop(0)
                if ASSIGN.match(o):
                    name, _, value = o.partition("=")
                    assign[name] = value
                elif o in ("-S", "--split-string") and w:
                    extra.append(w.pop(0))
                elif o.startswith("--split-string="):
                    extra.append(o.split("=", 1)[1])
                elif o.startswith("-S"):
                    extra.append(o[2:])
                elif o in ("-C", "--chdir") and w:
                    meta["chdir"] = w.pop(0)
                elif o.startswith("--chdir="):
                    meta["chdir"] = o.split("=", 1)[1]
                elif o.startswith("-C"):
                    meta["chdir"] = o[2:]
                elif o in ("-u", "--unset") and w:
                    w.pop(0)
                elif o == "--":
                    break
            changed = True
        elif p in ("command", "builtin", "exec", "nohup", "noglob", "nice", "caffeinate", "stdbuf", "unbuffer", "chronic"):
            w.pop(0)
            while w and w[0].startswith("-"):
                o = w.pop(0)
                if o in ("-n", "-a") and w and p in ("nice", "exec"):
                    w.pop(0)
            changed = True
        elif p == "timeout":
            w.pop(0)
            while w and w[0].startswith("-"):
                o = w.pop(0)
                if o in ("-s", "--signal", "-k", "--kill-after") and w:
                    w.pop(0)
            if w:
                w.pop(0)  # the duration
            changed = True
        elif p in ("xargs", "parallel"):
            w.pop(0)
            meta["xargs"] = True
            while w and w[0].startswith("-"):
                o = w.pop(0)
                if o in ("-I", "-J") and w:
                    meta["replace"] = w.pop(0)
                elif o.startswith(("-I", "-J", "-i")) and len(o) > 2:
                    meta["replace"] = o[2:]
                elif o in ("-i", "--replace"):
                    meta["replace"] = "{}"
                elif o.startswith("--replace="):
                    meta["replace"] = o.split("=", 1)[1]
                elif o in XARGS_VAL and w:
                    w.pop(0)
                elif o == "--":
                    break
            changed = True
        elif p in ("npx", "bunx", "pnpx"):
            w.pop(0)
            while w and w[0].startswith("-"):
                o = w.pop(0)
                if o in ("-c", "--call") and w:
                    extra.append(w.pop(0))
                elif o in NPX_VAL and w:
                    w.pop(0)
                elif o == "--":
                    break
            if w:
                w[0] = strip_version(w[0])
            changed = True
        elif p in ("pnpm", "yarn", "bun", "npm") and len(w) > 1 and w[1] in ("dlx", "exec", "x"):
            w = w[2:]
            while w and w[0].startswith("-"):
                o = w.pop(0)
                if o == "--":
                    break
            if w:
                w[0] = strip_version(w[0])
            changed = True
        elif p in ("pnpm", "yarn") and len(w) > 1 and base(w[1]) in TOOLS:
            w.pop(0)
            changed = True
        elif p == "bundle" and len(w) > 1 and w[1] == "exec":
            w = w[2:]
            changed = True
        elif p in ("op", "npvault", "doppler", "infisical") and len(w) > 1 and w[1] == "run":
            w = w[2:]
            while w and w[0] != "--":
                o = w.pop(0)
                if not o.startswith("-"):
                    break
            if w and w[0] == "--":
                w.pop(0)
            changed = True
        elif p in ("dotenv", "dotenvx") and "--" in w:
            w = w[w.index("--") + 1:]
            changed = True
    return w


def positionals(args, value_flags=()):
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            out.extend(args[i + 1:])
            break
        if a.startswith("-"):
            if a in value_flags and "=" not in a:
                i += 1
        else:
            out.append(a)
        i += 1
    return out


def has_seq(toks, *seq):
    m = len(seq)
    return any(tuple(toks[k:k + m]) == seq for k in range(len(toks) - m + 1))


def flag(args, *names):
    return any(a == x or a.startswith(x + "=") for a in args for x in names)


def safe_flag(args, names, yargs=False):
    """True when a safety flag (--dry-run, --local, ...) is really on: bare or =true/=1, the last occurrence
    deciding; --flag=false and --no-flag turn it off, and for yargs tools (wrangler) so does a following
    `false` word (--dry-run false). A danger flag (--linked, --prod) is read with flag(): any spelling counts."""
    on = False
    for k, a in enumerate(args):
        if a == "--":
            break
        for x in names:
            if a == x:
                on = True
                if yargs and k + 1 < len(args) and args[k + 1].lower() in ("true", "false"):
                    on = args[k + 1].lower() == "true"
            elif a.startswith(x + "="):
                on = a.split("=", 1)[1].strip().lower() in ("true", "1", "t")
            elif a == "--no-" + x[2:]:
                on = False
    return on


def gh_fields(args):
    """key -> value of the -f/-F/--field/--raw-field parameters of gh api."""
    out = {}
    for k, a in enumerate(args):
        val = None
        if a in ("-f", "-F", "--field", "--raw-field") and k + 1 < len(args):
            val = args[k + 1]
        elif a.startswith(("--field=", "--raw-field=")):
            val = a.split("=", 1)[1]
        elif re.match(r"^-[fF].", a):
            val = a[2:]
        if val is not None:
            key, _, v = val.partition("=")
            out[key.strip()] = v
    return out


def default_ref(name):
    """True when a branch field is absent or names (or may name) the default branch."""
    if name is None or name == "" or "\0" in name or "$" in name:
        return True
    name = name[len("refs/heads/"):] if name.startswith("refs/heads/") else name
    return name in DEFAULT_BRANCHES


def expand_braces(word, limit=256):
    """bash brace expansion of one word: comma lists and numeric or letter ranges (at most limit results)."""
    depth, start = 0, -1
    for k, ch in enumerate(word):
        if ch == "{":
            if depth == 0:
                start = k
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                inner, parts, d, last = word[start + 1:k], [], 0, 0
                for m, c2 in enumerate(inner):
                    if c2 == "{":
                        d += 1
                    elif c2 == "}":
                        d -= 1
                    elif c2 == "," and d == 0:
                        parts.append(inner[last:m])
                        last = m + 1
                rng = re.match(r"^(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])$", inner)
                if parts:
                    parts.append(inner[last:])
                elif rng:
                    a, b = rng.group(1), rng.group(2)
                    if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
                        x, y = int(a), int(b)
                        step = 1 if y >= x else -1
                        parts = [str(v) for v in range(x, y + step, step)][:limit]
                    elif a.isalpha() and b.isalpha():
                        x, y = ord(a), ord(b)
                        step = 1 if y >= x else -1
                        parts = [chr(v) for v in range(x, y + step, step)][:limit]
                if not parts:
                    continue
                out = []
                for p in parts:
                    for tail in expand_braces(word[:start] + p + word[k + 1:], limit):
                        out.append(tail)
                        if len(out) >= limit:
                            return out
                return out
    return [word]


def shell_args(args):
    """(command string or None, script path or None) for a shell's arguments; both None when the shell reads
    its script from standard input."""
    i, c, s = 0, False, False
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a in ("--command",) and i + 1 < len(args):
            return args[i + 1], None
        if a.startswith("--command="):
            return a.split("=", 1)[1], None
        if a in ("--rcfile", "--init-file"):
            i += 2
            continue
        if a.startswith("--"):
            i += 1
            continue
        if a[:1] in "-+" and len(a) > 1:
            if a[0] == "-" and "c" in a[1:]:
                c = True
            if a[0] == "-" and "s" in a[1:]:
                s = True
            i += 2 if a[-1] in "oO" else 1
            continue
        break
    rest = args[i:]
    if c:
        return (rest[0] if rest else ""), None
    if s:
        return None, None
    return None, (rest[0] if rest else None)


def push_option(name):
    """The push option(s) a long option names, with git's unique-prefix abbreviations, and whether it is
    negated (--no-...). An ambiguous abbreviation counts as every option it could be."""
    neg = False
    if name.startswith("--no-"):
        neg, name = True, "--" + name[5:]
    if name in PUSH_OPTS:
        return (name,), neg
    return tuple(o for o in PUSH_OPTS if o.startswith(name)), neg


def config_pairs(env):
    """(key, value) pairs from GIT_CONFIG_PARAMETERS and GIT_CONFIG_COUNT/KEY_n/VALUE_n."""
    out = []
    params = env.get("GIT_CONFIG_PARAMETERS")
    if params:
        for c in scan(params)[0]:
            for item in c["words"]:
                k, _, v = item.partition("=")
                out.append((k, v))
    try:
        count = int(env.get("GIT_CONFIG_COUNT", "0") or 0)
    except ValueError:
        count = 0
    for k in range(min(count, 100)):
        out.append((env.get("GIT_CONFIG_KEY_%d" % k, ""), env.get("GIT_CONFIG_VALUE_%d" % k)))
    return out


GIT_CODE_OPTS = {  # options whose value git runs as a shell command, per subcommand
    "clone": ("--upload-pack", "-u"), "fetch": ("--upload-pack",), "pull": ("--upload-pack",),
    "ls-remote": ("--upload-pack", "-u"), "archive": ("--exec",), "push": ("--receive-pack", "--exec"),
    "send-pack": ("--receive-pack", "--exec"), "fetch-pack": ("--upload-pack", "--exec"),
    "difftool": ("--extcmd", "-x"), "rebase": ("--exec", "-x"),
    "filter-branch": ("--setup", "--env-filter", "--tree-filter", "--index-filter", "--parent-filter",
                      "--msg-filter", "--commit-filter", "--tag-name-filter"),
}


def ext_command(url):
    """The command an ext:: URL runs, as shell text: ext::<cmd> <args> splits on unescaped spaces, and
    '% ' is a space and '%%' a percent sign inside an argument."""
    body, args, cur, k = url[len("ext::"):], [], [], 0
    while k < len(body):
        ch = body[k]
        if ch == "%" and k + 1 < len(body):
            cur.append({" ": " ", "%": "%"}.get(body[k + 1], "%" + body[k + 1]))
            k += 2
            continue
        if ch == " ":
            if cur:
                args.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        k += 1
    if cur:
        args.append("".join(cur))
    return quote_words(args)


def git_option_code(sub, rest):
    """Shell text that `git <sub> <rest>` runs because of its own options or arguments: --upload-pack, clone -u,
    archive --exec, push --receive-pack, difftool -x/--extcmd, rebase -x/--exec, the filter-branch filters,
    bisect run, submodule foreach, and every ext:: URL."""
    out = [ext_command(a) for a in rest if a.startswith("ext::")]
    opts = GIT_CODE_OPTS.get(sub, ())
    for k, a in enumerate(rest):
        if a == "--":
            break
        name = a.split("=", 1)[0]
        for o in opts:
            # git accepts a unique prefix of a long option (--upload-p=..., --exe ...)
            if o.startswith("--") and len(name) >= 4 and o.startswith(name):
                if "=" in a:
                    out.append(a.split("=", 1)[1])
                elif k + 1 < len(rest):
                    out.append(rest[k + 1])
            elif a == o and k + 1 < len(rest):
                out.append(rest[k + 1])
            elif not o.startswith("--") and a.startswith("-") and not a.startswith("--") and o[1] in a[1:]:
                # a short-option cluster (-qx 'cmd', -xcmd): the value follows the letter or is the next word
                tail = a[a.index(o[1], 1) + 1:]
                out.append(tail if tail else (rest[k + 1] if k + 1 < len(rest) else ""))
    # bisect run and submodule foreach run their words as a command (quoted) or, given one word, as a shell
    # string (joined): both readings are checked.
    if sub == "bisect" and rest[:1] == ["run"]:
        out += [" ".join(rest[1:]), quote_words(rest[1:])]
    if sub in ("submodule", "submodule--helper"):
        pos = [a for a in rest if not a.startswith("-")]
        if pos[:1] == ["foreach"]:
            k = rest.index("foreach") + 1
            while k < len(rest) and rest[k].startswith("-"):
                k += 1
            out += [" ".join(rest[k:]), quote_words(rest[k:])]
    return [c for c in out if c]


def quote_words(words):
    return " ".join("'" + a.replace("'", "'\\''") + "'" for a in words)


def truthy(value):
    return (value if value is not None else "true").strip().lower() in ("true", "yes", "on", "1", "")


def printed(args):
    """What echo or printf may print for these arguments, as several readings joined by newlines (the words
    on one line, one per line, and with \\n and \\t escapes applied): a shell reading it runs every line."""
    joined = " ".join(args)
    lines = "\n".join(args)
    return "\n".join([joined, lines, joined.replace("\\n", "\n").replace("\\t", "\t")])


def blank_cmd(words):
    return {"words": list(words), "spans": [], "flags": [], "braces": [False] * len(words), "sep": "", "end": "",
            "depth": 0, "heredocs": [], "heredoc_spans": [], "heredoc_literal": [], "herestrings": [], "redirs": [],
            "psubs": []}


VENV_SCRIPTS = ("activate", "activate.csh", "activate.fish", "activate.nu", "activate.ps1", "Activate.ps1",
                "activate.bat", "activate_this.py")
# Programs whose file writes note_writes models, or which create no file from their arguments.
MODELED_WRITERS = {"cd", "pushd", "popd", "export", "echo", "printf", "cat", "tee", "cp", "mv", "ln", "install", "sed",
                   "touch", "mkdir", "test", "[", "true", "false", "pwd", "ls", "grep", "egrep", "fgrep", "rg", "head",
                   "tail", "wc", "jq", "sort", "uniq", "cut", "tr", "basename", "dirname", "sleep", "date", "which",
                   "type", "command", "set", "unset", "shopt", "wait", "read", ":"}
# Programs that never run their arguments: the wrapper rule below leaves them alone.
NOT_WRAPPERS = {"grep", "egrep", "fgrep", "rg", "echo", "printf", "cat", "head", "tail", "wc",
                "ls", "jq", "cd", "pushd", "popd", "pwd", "true", "false", "test", "[", "sort",
                "uniq", "cut", "tr", "basename", "dirname", "mkdir", "touch", "rm", "rmdir", "cp", "mv", "ln",
                "chmod", "chown", "diff", "cmp", "stat", "file", "which", "type", "whereis", "man", "less", "more",
                "tee", "sleep", "date", "read", "set", "unset", "shift", "exit", "return", "local", "declare",
                "typeset", "readonly", "alias", "unalias", "hash", "shopt", "wait", "kill", "printenv", "du", "df",
                "export", ":", "[[", "]]", "let"}


def live_pattern(word, cmd):
    """A word bash may expand to a program name: unquoted pattern characters (find -name '*.md' is quoted) and
    at least one literal character in its last path segment ('dir/*' and * alone name no program)."""
    b = base(word)
    if not any(ch in b for ch in "*?[") or word in cmd.get("quoted_globs", ()):
        return False
    return bool(re.sub(r"\[[^]]*\]|[*?]", "", b))


def glob_words(words, cwd):
    """The words as bash would leave them after pathname expansion against the files that exist now (a pattern
    with no match stays as it is)."""
    out = []
    for wd in words:
        if "\0" in wd or wd in ("[", "[[", "]]") or not any(ch in wd for ch in "*?["):
            out.append(wd)
            continue
        try:
            if os.path.isabs(wd):
                found = sorted(glob.glob(wd))
            else:
                root = cwd.rstrip(os.sep) + os.sep
                found = [m[len(root):] for m in sorted(glob.glob(os.path.join(cwd, wd))) if m.startswith(root)]
        except Exception:
            found = []
        out.extend(found[:256] or [wd])
        if len(out) > 1024:
            return words
    return out


def venv_dirs(w):
    """The directories `python -m venv DIR...`, `virtualenv DIR` or `uv venv [DIR]` create, or None."""
    if not w:
        return None
    p, args = base(w[0]), w[1:]
    rest = None
    if re.match(r"^python[0-9.]*$", p):
        for k, a in enumerate(args):
            if a in ("-m", "-mvenv") or a.startswith("-m"):
                mod = args[k + 1] if a == "-m" and k + 1 < len(args) else a[2:]
                if mod in ("venv", "virtualenv"):
                    rest = args[k + (2 if a == "-m" else 1):]
                break
            if not a.startswith("-"):
                break
    elif p == "virtualenv":
        rest = args
    elif p == "uv" and args[:1] == ["venv"]:
        rest = args[1:]
        pos = positionals(rest, ("--python", "-p", "--prompt", "--index-url", "--seed"))
        return pos or [".venv"]
    if rest is None:
        return None
    pos = positionals(rest, ("--prompt", "-p", "--python", "--upgrade-deps"))
    return pos or None


def curl_config_args(text):
    """The options a curl config file (-K/--config, .curlrc) gives, as command-line words."""
    out = []
    for line in text.splitlines():
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        m = re.match(r"^(-{0,2})([A-Za-z0-9][A-Za-z0-9-]*)(?:[ \t]*[=:][ \t]*|[ \t]+|$)(.*)$", t)
        if not m:
            out.append(t)
            continue
        dashes, name, val = m.groups()
        val = val.strip()
        if val.startswith('"'):
            v, k = [], 1
            while k < len(val) and val[k] != '"':
                if val[k] == "\\" and k + 1 < len(val):
                    k += 1
                    v.append({"n": "\n", "t": "\t", "r": "\r", "v": "\v"}.get(val[k], val[k]))
                else:
                    v.append(val[k])
                k += 1
            val = "".join(v)
        out.append(("-" + name) if dashes == "-" or (not dashes and len(name) == 1) else ("--" + name))
        if val:
            out.append(val)
    return out


def rc_pairs(text):
    """(name, value) pairs of a wgetrc file or of wget -e commands, names folded the way wget folds them."""
    out = []
    for line in text.splitlines():
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        name, _, value = t.partition("=")
        out.append((re.sub(r"[-_]", "", name.strip().lower()), value.strip()))
    return out


def norm_url_text(a):
    """An argument as curl or wget may read its host: percent escapes decoded, compatibility forms and
    ideographic full stops folded, lower case."""
    t = a
    for _ in range(2):
        t = urllib.parse.unquote(t)
    t = unicodedata.normalize("NFKC", t).translate({0x3002: ".", 0xFF0E: ".", 0xFF61: "."}).lower()
    return t


def host_patterns(a):
    """Host patterns (fnmatch style) for an argument that holds curl URL globbing ({a,b} and [a-z] groups)."""
    t = norm_url_text(a)
    t = re.sub(r"\{[^{}]*\}|\[[^\[\]]*\]", "*", t)
    t = re.sub(r"^[a-z][a-z0-9+.*-]*://", "", t)
    host = re.split(r"[/?#]", t, 1)[0].rsplit("@", 1)[-1]
    host = re.sub(r":[0-9*]*$", "", host).strip("[]").rstrip(".")
    return [host] if host else []


BLOCK_OPEN = {"if", "while", "until", "for", "select", "case", "{"}
BLOCK_CLOSE = {"fi", "done", "esac", "}"}


def cd_runs_for_sure(cmd, frame):
    """Whether a cd in this command certainly runs in the current shell before the commands after it: a plain
    command at the start of an and-or list, or after && in a list with no || before it, not in the background,
    and not inside a compound command (if, while, until, for, select, case, { }, a function body) or coproc.
    frame is [compound commands open, an || earlier in this and-or list] for the subshell level; it is updated."""
    sep = cmd["sep"]
    if sep == "||":
        frame[1] = True
    elif sep in ("", ";", "\n", "&", "("):
        frame[1] = False
    w, k, coproc = cmd["words"], 0, False
    while k < len(w):
        x = w[k]
        if x in BLOCK_OPEN:
            frame[0] += 1
        elif x in BLOCK_CLOSE:
            frame[0] = max(0, frame[0] - 1)
        elif x == "function":
            k += 1  # the name of the function whose body follows
        elif x == "coproc":
            coproc = True
            if k + 2 < len(w) and w[k + 1] not in KEYWORDS and w[k + 2] in BLOCK_OPEN:
                k += 1  # coproc NAME { ...; }
        elif x not in ("then", "do", "else", "elif", "!", "time", "in"):
            break
        k += 1
    if frame[0] > 0 or coproc or cmd["end"] == "&":
        return False
    return sep in ("", ";", "\n", "(") or (sep == "&&" and not frame[1])


class Guard:
    def __init__(self, cwd):
        self.cwd = cwd if isinstance(cwd, str) and os.path.isdir(cwd) else (os.environ.get("PWD") or "/")
        self.seen = set()          # (script path, working directory) already checked in this run
        self.workflows = {}        # repository root -> (tag workflow, release workflow), read once per run
        self.alt = set()           # directories a cd may have moved later commands to (pipelines, zsh)
        self.env = {}              # variables exported or assigned earlier in the command
        self.written = {}          # file -> content written earlier in the command (None: unknown)
        self.created_tags = set()
        self.created_branches = set()
        self.dirs = []             # the pushd stack
        self.uncertain = False     # a cd went to a directory the guard cannot resolve
        # A cd that may or may not run (after || or &, inside if/while/until/for/select/case, a function body or
        # coproc) left the shell either in self.cwd or in one of self.alt: the repository is not known.
        self.cwd_unsure = False
        self.pd_changed = False    # push.default or a remote's push refspecs are set earlier in the command
        self.upstream_changed = set()  # branches whose upstream is set earlier in the command ("*": any)
        # Every branch an earlier command in the line may have moved HEAD to, as (repository root, branch):
        # root None when the repository is known only at run time, branch "?" when the guard cannot name it.
        self.line_heads = []
        self.head_unknown = None   # why HEAD's branch after this line's earlier commands cannot be known at all
        self.unknown_writer = False  # an earlier command may have created files the guard did not model
        self.literal_hash = False  # read # literally at every level (an interactive zsh without interactive_comments)
        self.quoted_data = False   # quoted words can only be data (see quoted_text_is_data): not re-checked as code

    def resolve(self, word):
        """A path word with $VAR, ${VAR} (from this command's variables, then the environment) and a leading
        $(git rev-parse --show-toplevel) resolved; None when it cannot be known before it runs."""
        if "\0" in word:
            # Only a literal $(git rev-parse --show-toplevel) is known before the command runs; any other
            # substitution may name any directory (round 3: cd "$(echo /other/repo)" && git push).
            if not word.startswith("\0\x01") or "\0" in word[2:] or self.uncertain or self.cwd_unsure:
                return None
            top = self.git_q((self.cwd, None, None), "rev-parse", "--show-toplevel")[1]
            return top + word[2:] if top else None
        missing = []

        def var(m):
            name = m.group(1) or m.group(2)
            value = self.env.get(name, self.cwd if name == "PWD" else os.environ.get(name))
            if value is None or "\0" in value or (name == "PWD" and name not in self.env and self.cwd_unsure):
                missing.append(name)
                return ""
            return value

        out = re.sub(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", var, word)
        return None if missing or "$" in out else out

    def path(self, p, cwd=None):
        p = os.path.expanduser(p)
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(cwd or self.cwd, p))

    # ---- read-only git queries --------------------------------------------------------------------

    def git_q(self, repo, *cmd):
        cwd, gd, wt = repo
        argv = ["git", "-C", cwd] + (["--git-dir=" + gd] if gd else []) + (["--work-tree=" + wt] if wt else [])
        try:
            r = subprocess.run(argv + list(cmd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3)
            return r.returncode, r.stdout.decode("utf-8", "replace").strip()
        except Exception:
            return 1, ""

    def branch(self, repo):
        return self.git_q(repo, "symbolic-ref", "--short", "-q", "HEAD")[1] or None

    def is_ref(self, repo, ref):
        return self.git_q(repo, "show-ref", "--verify", "--quiet", ref)[0] == 0

    def roots(self, repo):
        """The work-tree roots whose .github/workflows describe the repository git would push from."""
        cwd, gd, wt = repo
        out = []
        if wt:
            out.append(wt)
        if gd and os.path.basename(os.path.normpath(gd)) == ".git":
            out.append(os.path.dirname(os.path.normpath(gd)))
        top = self.git_q(repo, "rev-parse", "--show-toplevel")[1]
        if top:
            out.append(top)
        parts = os.path.normpath(cwd).split(os.sep)
        if ".git" in parts:
            out.append(os.sep.join(parts[:parts.index(".git")]) or os.sep)
        if gd or wt:
            t2 = self.git_q((cwd, None, None), "rev-parse", "--show-toplevel")[1]
            if t2:
                out.append(t2)
        return list(dict.fromkeys(out))

    def triggers(self, root):
        """(tag workflow, release workflow) of a repository root: workflows that run on tag pushes or tag
        creation, and on GitHub releases. It reads at most 100 workflow files and the first 256 KiB of each;
        tag patterns are not parsed, so any tag trigger counts."""
        if root not in self.workflows:
            tag = rel = None
            d = os.path.join(root, ".github", "workflows")
            try:
                names = sorted(x for x in os.listdir(d) if x.endswith((".yml", ".yaml")))[:100]
            except Exception:
                names = []
            for name in names:
                p = os.path.join(d, name)
                try:
                    if not os.path.isfile(p):
                        continue
                    with open(p, "rb") as f:
                        t = f.read(MAX_SCRIPT_BYTES).decode("utf-8", "replace")
                except Exception:
                    continue
                if tag is None and TAG_TRIGGER.search(t):
                    tag = ".github/workflows/" + name
                if rel is None and RELEASE_TRIGGER.search(t):
                    rel = ".github/workflows/" + name
            self.workflows[root] = (tag, rel)
        return self.workflows[root]

    def tag_workflow(self, repo, release=False):
        for root in self.roots(repo):
            tag, rel = self.triggers(root)
            if tag or (release and rel):
                return tag or rel
        return None

    def repos(self, repo, fixed):
        """The repository and, when the working directory is uncertain (a cd in a pipeline), the same command
        in each directory a cd may have moved it to."""
        out = [repo]
        if not fixed:
            out += [(a, None, None) for a in sorted(self.alt) if a != repo[0]]
        return out

    # ---- scripts ------------------------------------------------------------------------------------

    def script_source(self, p, search=False):
        """(content, problem) for a script that a shell or source reads. content is "" when the script was
        checked already from this directory, is empty or is a device; problem names why it cannot be read."""
        if p in ("/dev/null", "/dev/zero"):
            return "", None
        q = os.path.expanduser(p)
        if os.path.isabs(q):
            cands = [q]
        else:
            dirs = [self.cwd] + sorted(self.alt)
            top = self.git_q((self.cwd, None, None), "rev-parse", "--show-toplevel")[1]
            if top:
                dirs.append(top)
            if search and "/" not in q:
                dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d] + dirs
            cands = [os.path.normpath(os.path.join(d, q)) for d in dirs]
        if any(ch in q for ch in "*?["):  # bash expands an unquoted pattern to the first match
            cands = [m for c in cands for m in sorted(glob.glob(c))[:1]] + cands
        for c in dict.fromkeys(cands):
            norm = os.path.normpath(c)
            if norm in self.written:
                content = self.written[norm]
                if isinstance(content, tuple):  # a copy: what the source holds now
                    try:
                        if not os.path.isfile(os.path.realpath(content[1])):
                            raise OSError("not a regular file")  # a link to /dev/stdin, a FIFO, a device
                        with open(content[1], "rb") as fh:
                            data = fh.read(MAX_SCRIPT_BYTES + 1)
                        content = None if len(data) > MAX_SCRIPT_BYTES else data.decode("utf-8", "replace")
                    except Exception:
                        content = None
                if content is None:
                    return None, UNCHECKED + "%s is written earlier in this command by a program whose output " \
                        "the guard cannot see" % p
                return content, None
            try:
                if not os.path.exists(c):
                    continue
                full = os.path.realpath(c)
                key = (full, self.cwd)
                if key in self.seen:
                    return "", None
                self.seen.add(key)
                if full in ("/dev/null", "/dev/zero"):
                    return "", None
                if not os.path.isfile(full):  # a FIFO, a socket, a device or a link to /dev/stdin
                    return None, UNCHECKED + "script %s is not a regular file (a pipe, a device or a link to " \
                        "standard input), so the guard cannot read it" % p
                if os.path.getsize(full) > MAX_SCRIPT_BYTES:
                    return None, UNCHECKED + "script %s is larger than %d KiB, too large to check" % (
                        p, MAX_SCRIPT_BYTES // 1024)
                with open(full, "rb") as f:
                    return f.read().decode("utf-8", "replace"), None
            except Exception:
                return None, UNCHECKED + "script %s cannot be read" % p
        return None, "MISSING:script %s was not found when the command was checked, and an earlier command in " \
            "the line may create it" % p

    def run_file(self, p, depth, search=False, missing_ok=False):
        """Check the script a shell or source reads. A script that does not exist is fine when nothing earlier in
        the line could have created it (bash then runs nothing); otherwise it blocks, as does one it cannot read."""
        q = self.resolve(p)
        if q is None or (self.uncertain and not os.path.isabs(os.path.expanduser(q))):
            if missing_ok:
                return None
            return UNCHECKED + "the script path %s is known only when the command runs" % p.replace("\0", "$(...)")
        if self.alt and not os.path.isabs(os.path.expanduser(q)):
            # The working directory is one of several (a cd that may not run, a cd in the last stage of a pipeline):
            # the script at this relative path is checked in each of them, not only in the first that has one.
            saved, alt = self.cwd, self.alt
            try:
                for d in [saved] + sorted(alt):
                    self.cwd, self.alt = d, set()
                    r = self.run_file_in(q, depth, search, missing_ok)
                    if r:
                        return r
                return None
            finally:
                self.cwd, self.alt = saved, alt
        return self.run_file_in(q, depth, search, missing_ok)

    def run_file_in(self, q, depth, search, missing_ok):
        content, problem = self.script_source(q, search)
        if problem:
            if problem.startswith("MISSING:"):
                return None if missing_ok or not self.unknown_writer else UNCHECKED + problem[len("MISSING:"):]
            return problem
        if not content:
            return None
        saved = self.literal_hash
        self.literal_hash = False  # a script file is read by a non-interactive shell, which knows comments
        try:
            return self.check_script(content, depth + 1)
        finally:
            self.literal_hash = saved

    def stdin_code(self, cmd, prev, depth):
        """A shell (or source /dev/stdin) reading its script from standard input: heredocs, here-strings, a <
        redirection and the previous stage of a pipe."""
        for b in cmd["heredocs"] + cmd["herestrings"]:
            r = self.check_script(b, depth + 1)
            if r:
                return r
        for op, target in cmd["redirs"]:
            if op == "<":
                r = self.run_file(target, depth)
                if r:
                    return r
        if prev is not None and cmd["sep"] == "|":
            pw = unwrap(prev["words"], [])
            if pw and base(pw[0]) == "cat":
                for f in pw[1:]:
                    if not f.startswith("-"):
                        r = self.run_file(f, depth, missing_ok=True)
                        if r:
                            return r
            for op, target in prev["redirs"]:
                if op == "<":
                    r = self.run_file(target, depth, missing_ok=True)
                    if r:
                        return r
            # `printf '...' | bash`: the previous command's arguments and heredocs become code.
            for b in [printed(pw[1:])] + prev["heredocs"] + prev["herestrings"]:
                r = self.check_script(b, depth + 1)
                if r:
                    return r
        return None

    def psub_code(self, cmd, depth):
        """A shell or source reading <(...): the output of cat FILE, echo and printf is checked as code."""
        for t in cmd["psubs"]:
            for c in scan(t)[0]:
                pw = unwrap(c["words"], [])
                p = base(pw[0]) if pw else ""
                if p == "cat":
                    for f in pw[1:]:
                        if not f.startswith("-"):
                            r = self.run_file(f, depth, missing_ok=True)
                            if r:
                                return r
                    for b in c["heredocs"] + c["herestrings"]:
                        r = self.check_script(b, depth + 1)
                        if r:
                            return r
                elif p in ("echo", "printf"):
                    r = self.check_script(printed(pw[1:]), depth + 1)
                    if r:
                        return r
        return None

    def note_writes(self, cmd, prev):
        """Remember the files this command writes, so a later `bash FILE` or `source FILE` reads what it
        wrote (None when the content cannot be known)."""
        w = unwrap(cmd["words"], [])
        p, args = (base(w[0]), w[1:]) if w else ("", [])
        if p == "cat" and not [a for a in args if a != "-"]:
            content = "\n".join(cmd["heredocs"] + cmd["herestrings"])
        elif p in ("echo", "printf"):
            content = printed(args)
        else:
            content = None
        for op, target in cmd["redirs"]:
            if ">" in op and target not in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                f = os.path.normpath(self.path(target))
                old = self.written.get(f, "")
                old = None if isinstance(old, tuple) else old
                if ">>" in op and content is not None and old is not None:
                    try:
                        if not old and os.path.isfile(f):
                            with open(f, "rb") as fh:
                                old = fh.read(MAX_SCRIPT_BYTES).decode("utf-8", "replace")
                    except Exception:
                        old = None
                    self.written[f] = None if old is None else old + "\n" + content
                else:
                    self.written[f] = content
        if p == "tee":
            known = None
            if prev is not None and cmd["sep"] == "|":
                pw = unwrap(prev["words"], [])
                if pw and base(pw[0]) in ("echo", "printf"):
                    known = printed(pw[1:])
                elif pw and base(pw[0]) == "cat" and len(pw) == 1:
                    known = "\n".join(prev["heredocs"] + prev["herestrings"])
            for a in args:
                if not a.startswith("-"):
                    self.written[os.path.normpath(self.path(a))] = known
        elif p in ("cp", "mv", "install", "ln") and len([a for a in args if not a.startswith("-")]) >= 2:
            pos = [a for a in args if not a.startswith("-")]
            copied = ("copy", self.path(pos[0])) if len(pos) == 2 else None  # read only if it is run later
            dst = os.path.normpath(self.path(pos[-1]))
            self.written[dst] = copied
            for src in pos[:-1]:
                self.written[os.path.normpath(os.path.join(dst, os.path.basename(src)))] = copied
        elif venv_dirs(w) is not None:
            for d in venv_dirs(w):  # python -m venv writes its own activate scripts
                for sub in ("bin", "Scripts"):
                    for name in VENV_SCRIPTS:
                        self.written[os.path.normpath(self.path(os.path.join(d, sub, name)))] = ""
        elif p == "touch":
            for a in args:
                f = os.path.normpath(self.path(a))
                if not a.startswith("-") and not os.path.exists(f) and f not in self.written:
                    self.written[f] = ""
        elif p == "sed" and any(a.startswith("-i") or a.startswith("--in-place") for a in args):
            for a in args[1:]:
                if not a.startswith("-"):
                    self.written[os.path.normpath(self.path(a))] = None
        elif p in ("curl", "wget"):
            for k, a in enumerate(args):
                if a in ("-o", "--output", "-O", "--output-document") and k + 1 < len(args) and \
                        not (p == "curl" and a == "-O"):
                    self.written[os.path.normpath(self.path(args[k + 1]))] = None
                elif a.startswith(("--output=", "--output-document=")):
                    self.written[os.path.normpath(self.path(a.split("=", 1)[1]))] = None

    def creates_known(self, cmd):
        """True when every file this command may create is modelled by note_writes (or it creates none)."""
        w = unwrap(cmd["words"], [], {})
        if not w:
            return True
        if base(w[0]) in MODELED_WRITERS or venv_dirs(w) is not None:
            return True
        return inert_command(dict(cmd, redirs=[]))  # redirections are modelled by note_writes

    def note_config(self, sub, rest, repo, unknown):
        """Remember git settings this command changes that decide where a later bare git push goes, and every branch
        an earlier command may move HEAD to (with the repository it moved in: None when that is unknown)."""
        root = None if unknown else (self.git_q(repo, "rev-parse", "--show-toplevel")[1] or None)

        def moved(name):
            self.line_heads.append((root, name))
        if sub == "config":
            pos = [a for a in rest if not a.startswith("-")]
            reading = any(a in ("--get", "--get-all", "--get-regexp", "-l", "--list", "--show-origin", "get", "list")
                          for a in rest + pos[:1])
            if pos[:1] in (["set"], ["unset"]):
                pos = pos[1:]
            key = pos[0].lower() if pos else ""
            if not reading and (key in ("push.default", "push.autosetupremote") or re.match(r"^remote\..+\.push$", key)):
                self.pd_changed = True
            if not reading and re.match(r"^branch\..+\.(merge|remote|pushremote)$", key):
                self.upstream_changed.add("*")
            if not reading and (key == "core.hookspath" or key.startswith(("alias.", "include.", "includeif."))):
                self.head_unknown = "git config %s earlier in this command can run commands (hooks or aliases) " \
                    "that move HEAD" % key
        elif sub == "branch" and any(a == "--move" or re.match(r"^-[a-zA-Z]*[mM]", a) for a in rest):
            self.head_unknown = "git branch -m/-M/--move earlier in this command renames a branch, which can be " \
                "the one HEAD names"
        elif sub == "symbolic-ref" and (any(a in ("-d", "--delete") for a in rest) or
                                        len(positionals(rest, ("-m",))) >= 2):
            self.head_unknown = "git symbolic-ref earlier in this command repoints a symbolic ref such as HEAD"
        elif sub == "stash" and rest[:1] == ["branch"]:
            pos = positionals(rest[1:])
            moved(pos[0] if pos and "\0" not in pos[0] and "$" not in pos[0] else "?")
        elif sub == "rebase":
            pos = positionals(rest, ("--onto", "-s", "--strategy", "-X", "--strategy-option", "-x", "--exec", "-C",
                                     "--whitespace", "-S", "--gpg-sign"))
            target = pos[0] if "--root" in rest and pos else (pos[1] if len(pos) > 1 else None)
            if target is not None:  # git rebase <upstream> <branch> checks out <branch> first
                moved(target if "\0" not in target and "$" not in target else "?")
        elif sub == "branch" and any(a in ("-u", "-t", "--track") or a.startswith(("--set-upstream-to", "-u", "--track"))
                                     for a in rest):
            self.upstream_changed.add("*")
        elif sub in ("checkout", "switch"):
            for k, a in enumerate(rest):
                if a in ("-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan") and k + 1 < len(rest):
                    moved(rest[k + 1] if "\0" not in rest[k + 1] and "$" not in rest[k + 1] else "?")
                    if any(x in ("-t", "--track") or x.startswith("--track") for x in rest) or \
                            len(positionals(rest[k + 2:])) > 0:
                        self.upstream_changed.add(rest[k + 1])  # a start point can set the upstream
                    break
            else:
                pos = positionals(rest)
                if "-" in rest[:1] or "-" in pos[:1]:
                    moved("?")  # the previous branch
                    return
                if "--" in rest or not pos:
                    return  # git checkout -- <paths>
                name = pos[0]
                if name in DEFAULT_BRANCHES or (not unknown and self.is_ref(repo, "refs/heads/" + name)):
                    moved(name)
                elif unknown or sub == "switch" or name == "-" or "\0" in name or "$" in name:
                    moved("?")  # some branch, which the guard cannot name

    def note_git_override(self, cmd):
        """A shell function or alias named git, defined earlier in the line, can run anything in place of the git
        commands after it (a checkout back to main among them): HEAD's branch is then unknown."""
        w = cmd["words"]
        if (cmd["end"] == "(" and w and base(w[-1]) == "git" and (len(w) == 1 or w[:1] == ["function"])) or \
                (w[:1] == ["function"] and len(w) > 1 and w[1].split("(", 1)[0] == "git") or \
                (w[:1] == ["alias"] and any(a.lstrip("-").startswith("git=") or a == "git" for a in w[1:])):
            self.head_unknown = "a shell function or alias named git is defined earlier in this command"

    def note_git_paths(self, cmd):
        """A command other than git that names a path in a .git directory and is not inert (a hook written by
        printf, chmod +x .git/hooks/post-checkout, python -c "open('.git/HEAD', 'w')"): it can make a later git
        command move HEAD, so HEAD's branch is unknown."""
        w = cmd["words"]
        if not w or base(w[0]) == "git" or inert_command(cmd):
            return
        for x in w[1:] + [t for _op, t in cmd["redirs"]] + cmd["heredocs"] + cmd["herestrings"]:
            if GIT_PATH.search(x):
                self.head_unknown = "a command earlier in this line (%s) uses a path in a .git directory, " \
                    "which can move HEAD" % base(w[0])
                return

    def note_refs(self, sub, rest):
        """Remember tags and branches that this command creates for the pushes after it."""
        if sub == "tag":
            if not any(a in ("-d", "--delete", "-l", "--list", "-v", "--verify") or a.startswith(("-n", "--contains",
                       "--points-at", "--merged", "--no-merged")) for a in rest):
                pos = positionals(rest, ("-m", "--message", "-F", "--file", "-u", "--local-user", "--cleanup",
                                         "--format", "--sort", "--color", "--column"))
                if pos:
                    self.created_tags.add(pos[0])
        elif sub in ("checkout", "switch", "worktree"):
            for k, a in enumerate(rest):
                if a in ("-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan") and k + 1 < len(rest):
                    self.created_branches.add(rest[k + 1])
        elif sub == "branch":
            if not any(a.startswith(("-d", "-D", "--delete", "-l", "--list", "-a", "-r", "--show", "-v", "--contains",
                                     "--merged", "--no-merged", "--points-at", "--format", "--sort", "--edit",
                                     "--unset", "--set-upstream-to", "-u")) for a in rest):
                pos = positionals(rest)
                if pos:
                    self.created_branches.add(pos[-1] if any(a in ("-m", "-M", "-c", "-C") for a in rest) else pos[0])

    # ---- entry points -----------------------------------------------------------------------------

    def check_script(self, text, depth=0):
        if not text:
            return None
        if self.literal_hash:
            text = hash_literal(text)
        if depth > MAX_DEPTH:
            return "command nested too deeply to check (more than %d levels)" % MAX_DEPTH
        commands, nested, info = scan(text)
        if info["deep"]:
            return "command nested too deeply to check"
        todo = {}
        for t, owner in nested:
            todo.setdefault(owner, []).append(t)
        entry, level, prev = {}, 0, None
        return self.check_commands(commands, todo, entry, level, prev, depth)

    def check_commands(self, commands, todo, entry, level, prev, depth):
        # Per subshell level: [compound commands open (if, while, until, for, select, case, { }), whether an ||
        # came earlier in the current and-or list]. A cd moves the shell for sure only outside both.
        frames = {level: [0, False]}
        for idx, cmd in enumerate(commands):
            while level < cmd["depth"]:
                level += 1
                entry[level] = (self.cwd, self.uncertain, self.cwd_unsure)
                frames[level] = [0, False]
            while level > cmd["depth"]:
                self.cwd, self.uncertain, self.cwd_unsure = entry.pop(level, (self.cwd, self.uncertain,
                                                                              self.cwd_unsure))
                frames.pop(level, None)
                level -= 1
            for inner in todo.pop(idx, []):
                r = self.nested(inner, depth)
                if r:
                    return r
            fr = frames.setdefault(level, [0, False])
            sure = cd_runs_for_sure(cmd, fr)
            self.follow_cd(cmd, sure)
            self.note_git_override(cmd)
            r = self.check_command(cmd, prev, depth)
            if r:
                return r
            self.note_git_paths(cmd)
            self.note_writes(cmd, prev)
            if not self.creates_known(cmd):
                self.unknown_writer = True
            prev = cmd
        while level > 0:
            self.cwd, self.uncertain, self.cwd_unsure = entry.pop(level, (self.cwd, self.uncertain, self.cwd_unsure))
            level -= 1
        for owner in sorted(todo):
            for inner in todo[owner]:
                r = self.nested(inner, depth)
                if r:
                    return r
        return None

    def nested(self, text, depth):
        """A substitution or child shell: a cd inside it does not move the commands after it."""
        saved, alt, unsure, maybe = self.cwd, set(self.alt), self.uncertain, self.cwd_unsure
        try:
            return self.check_script(text, depth + 1)
        finally:
            self.cwd, self.alt, self.uncertain, self.cwd_unsure = saved, alt, unsure, maybe

    def follow_cd(self, cmd, sure=True):
        w = list(cmd["words"])
        while w and (w[0] in KEYWORDS or w[0] == "time"):
            w.pop(0)
        if not w or base(w[0]) not in ("cd", "pushd", "popd") or cmd["end"] == "|":
            return  # not a cd, or a stage of a pipeline that bash and zsh both run in a subshell
        prog = base(w[0])
        args = [a for a in w[1:] if not (a.startswith(("-", "+")) and a != "-")]
        word = None
        if prog == "popd":
            target = self.dirs.pop() if self.dirs else None
        elif args and args[0] == "-":
            target = None
        else:
            word = self.resolve(args[0]) if args else "~"
            if word is not None and self.uncertain and not os.path.isabs(os.path.expanduser(word)):
                word = None  # relative to a directory the guard does not know
            target = self.path(word) if word is not None else None
        if target is None or not os.path.isdir(target):
            self.uncertain = True  # later relative paths and the repository cannot be resolved
            return
        # The same relative cd from each other directory the shell may be in.
        rel = word is not None and not os.path.isabs(os.path.expanduser(word))
        others = {self.path(word, a) if rel and os.path.isdir(self.path(word, a)) else a for a in self.alt}
        if cmd["sep"] == "|":
            self.alt.add(target)  # the last stage: a subshell in bash, the current shell in zsh
            return
        if not sure:
            # The cd may not run (after || or &, in an if/while/until/for/select/case body, a function body or
            # coproc): the shell is in self.cwd or in target, and the repository is unknown from here on.
            self.alt = self.alt | others | {target}
            self.cwd_unsure = True
            if prog in ("pushd", "popd"):
                self.dirs = []  # the directory stack is unknown too
            return
        self.uncertain = False  # an existing directory: known again
        if rel:
            self.alt = others
        else:
            self.cwd_unsure = False  # an absolute directory the shell is certainly in
        if prog == "pushd":
            self.dirs.append(self.cwd)
        self.cwd = target

    def check_command(self, cmd, prev, depth, via=None):
        extra, meta = [], {"assign": {}}
        if via == "find":
            meta["xargs"], meta["replace"] = True, "{}"
        words = cmd["words"]
        if any(cmd["braces"]):
            words = [x for wd, br in zip(cmd["words"], cmd["braces"]) for x in (expand_braces(wd) if br else [wd])]
        if not cmd.get("globbed"):
            alt = glob_words(words, self.cwd)
            if alt != words:  # bash expands unquoted patterns that match files: check both readings
                r = self.check_command(dict(cmd, words=alt, braces=[False] * len(alt), globbed=True), prev, depth, via)
                if r:
                    return r
        w = unwrap(words, extra, meta)
        for s in extra:
            r = self.nested(s, depth)
            if r:
                return r
        # A quoted value can still be code: test -v, let, unset and arithmetic evaluate array subscripts,
        # and a value stored here can be expanded again later in the line.
        for x in list(words) + cmd["herestrings"] + [t for _op, t in cmd["redirs"]] + list(meta["assign"].values()):
            if not self.quoted_data and any(m in x for m in ("$(", "`", "${", "$[")):
                inner = []
                body_subs(x, 0, len(x), new_info(), inner, 0)
                for t, _o in inner:
                    r = self.nested(t, depth)
                    if r:
                        return r
        for name, value in meta["assign"].items():
            if name in CMD_ENV:
                r = self.nested(value.lstrip("!"), depth)
                if r:
                    return r
        env = dict(self.env)
        env.update(meta["assign"])
        if not w:
            self.env.update(meta["assign"])
            return None
        saved, unsure, maybe = self.cwd, self.uncertain, self.cwd_unsure
        if meta.get("chdir"):
            d = self.resolve(meta["chdir"])
            if d is None or (self.uncertain and not os.path.isabs(os.path.expanduser(d))):
                self.uncertain = True  # env -C "$(...)": the directory is known only when it runs
            else:
                target = self.path(d)
                self.cwd = target if os.path.isdir(target) else self.cwd
                self.uncertain = self.uncertain and not os.path.isabs(os.path.expanduser(d))
                self.cwd_unsure = self.cwd_unsure and not os.path.isabs(os.path.expanduser(d))
        try:
            return self.check_program(w, cmd, prev, depth, meta, env)
        finally:
            self.cwd, self.uncertain, self.cwd_unsure = saved, unsure, maybe

    def check_program(self, w, cmd, prev, depth, meta, env):
        prog, args = base(w[0]), w[1:]
        ctx = {"meta": meta, "env": env, "depth": depth, "fixed": bool(meta.get("chdir")), "cmd": cmd, "prev": prev}
        if any(ch in prog for ch in "*?[") and prog not in ("[", "[["):
            # A pattern as the program (supa[b]ase, /opt/bin/supa?ase): bash runs whatever it matches, so every
            # guarded program the pattern could name is checked.
            for name in sorted(GLOB_NAMES):
                if fnmatch.fnmatchcase(name, prog):
                    r = self.check_command(dict(blank_cmd([name] + args), heredocs=cmd["heredocs"],
                                                herestrings=cmd["herestrings"], redirs=cmd["redirs"],
                                                psubs=cmd["psubs"], sep=cmd["sep"], globbed=True), prev, depth)
                    if r:
                        return r
        if prog == "export" or (prog in ("declare", "typeset") and any(a.startswith("-") and "x" in a for a in args)):
            for a in args:
                if ASSIGN.match(a):
                    name, _, value = a.partition("=")
                    self.env[name] = value
                    if name in CMD_ENV:
                        r = self.nested(value.lstrip("!"), depth)
                        if r:
                            return r
            return None
        if meta.get("xargs"):
            r = self.xargs(prog, args, meta)
            if r:
                return r
        if prog == "find":
            r = self.find_exec(args, depth)
            if r:
                return r
        if prog in SHELLS:
            return self.shell(prog, args, cmd, prev, depth, env)
        if prog == "eval":
            return self.check_script(" ".join(args), depth + 1)
        if prog == "trap":
            pos = [a for a in args if a not in ("--", "-p", "-l", "-P")]
            return self.check_script(pos[0], depth + 1) if pos else None
        if prog in ("mapfile", "readarray"):
            for k, a in enumerate(args):
                if a.startswith("-") and not a.startswith("--") and "C" in a:
                    code = a[a.index("C") + 1:] or (args[k + 1] if k + 1 < len(args) else "")
                    r = self.check_script(code, depth + 1)
                    if r:
                        return r
            return None
        if prog in ("at", "batch"):  # they run their input (or -f FILE) later as a shell script
            for k, a in enumerate(args):
                if a == "-f" and k + 1 < len(args):
                    return self.run_file(args[k + 1], depth)
                if a.startswith("-f") and len(a) > 2:
                    return self.run_file(a[2:], depth)
            return self.stdin_code(cmd, prev, depth)
        if prog == "crontab":
            pos = [a for a in args if not a.startswith("-") or a == "-"]
            if not pos and any(a in ("-l", "-r", "-e", "-ir") or a.startswith("-l") for a in args):
                return None
            target = pos[0] if pos else "-"
            # A crontab line is read as a command: its schedule fields become an unknown program (or a pattern),
            # which the wrapper and pattern rules below see through.
            return self.stdin_code(cmd, prev, depth) if target == "-" else self.run_file(target, depth)
        r = self.string_wrapper(prog, args, depth)
        if r:
            return r
        if prog == "ssh":
            rest, i = [], 0
            vals = set("bcDEeFIiJLlmOopQRSWw")
            while i < len(args):
                a = args[i]
                if a.startswith("-") and len(a) == 2 and a[1] in vals:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                rest = args[i + 1:]
                break
            return self.nested(" ".join(rest), depth) if rest else None
        if prog in ("source", "."):
            return self.source(args, cmd, prev, depth)
        if "/" in w[0] and prog.endswith((".sh", ".bash")):
            saved, alt, unsure, maybe = self.cwd, set(self.alt), self.uncertain, self.cwd_unsure
            try:
                r = self.run_file(w[0], depth)  # a child shell: its cd does not move this one
            finally:
                self.cwd, self.alt, self.uncertain, self.cwd_unsure = saved, alt, unsure, maybe
            if r:
                return r
        if prog == "rg" and any(a.startswith(("--pre", "--hostname-bin")) for a in args):
            return "rg --pre runs a program on every file it searches"
        rule = RULES.get(prog)
        if rule:
            return rule(self, args, ctx)
        if prog in SCRIPT_RUNNERS or prog.endswith((".mjs", ".js", ".cjs", ".ts")):
            return self.node_script([w[0]] + args if prog.endswith((".mjs", ".js", ".cjs", ".ts")) else args)
        if prog not in NOT_WRAPPERS:
            # An unknown program may be a wrapper (setsid, flock, ionice, taskset, chrt, arch, uv run, docker run,
            # ...): when a guarded program name follows it, the words from there on are checked as a command.
            for k, a in enumerate(args):
                if base(a) in WRAPPED or (live_pattern(a, cmd) and
                                          any(fnmatch.fnmatchcase(x, base(a)) for x in GLOB_NAMES)):
                    sub = dict(cmd, words=args[k:], braces=[False] * (len(args) - k), globbed=False)
                    r = self.check_command(sub, prev, depth + 1)
                    if r:
                        return r
        return None

    def string_wrapper(self, prog, args, depth):
        """Programs that run a string they are given as a shell command (script -c, flock -c, su -c, watch, ...)."""
        codes = []
        if prog in ("script", "flock", "su", "runuser", "sg", "nix-shell", "expect"):
            for k, a in enumerate(args):
                if a in ("-c", "--command", "--run") and k + 1 < len(args):
                    codes.append(args[k + 1])
                elif a.startswith(("--command=", "--run=")):
                    codes.append(a.split("=", 1)[1])
                elif re.match(r"^-[A-Za-z]*c$", a) and k + 1 < len(args):
                    codes.append(args[k + 1])
                elif re.match(r"^-[A-Za-z]*c.+", a) and prog in ("script", "flock"):
                    codes.append(a[a.index("c") + 1:])
            if prog == "sg":
                pos = positionals(args, ("-c",))
                codes += pos[1:]
        elif prog == "watch":
            pos = positionals(args, ("-n", "--interval", "-d", "--differences", "-q", "--equexit", "--errexit"))
            if pos:
                codes.append(" ".join(pos))
        elif prog in ("hyperfine", "tmux", "screen", "byobu", "entr", "nohup", "systemd-run", "tsp", "ts", "pueue"):
            codes += [a for a in args if not a.startswith("-") and " " in a]
        for c in codes:
            r = self.check_script(c, depth + 1)
            if r:
                return r
        return None

    def shell(self, prog, args, cmd, prev, depth, env):
        script, path = shell_args(args)
        saved, alt, hashes, unsure, maybe = self.cwd, set(self.alt), self.literal_hash, self.uncertain, self.cwd_unsure
        self.literal_hash = False  # a child shell is not interactive: it reads comments
        try:
            for var in ("BASH_ENV", "ENV"):
                if env.get(var):
                    r = self.run_file(env[var], depth)
                    if r:
                        return r
            r = self.startup_files(prog, args, env, depth)
            if r:
                return r
            if script is not None:
                return self.check_script(script, depth + 1)
            if path is not None:
                if path in STDIN_PATHS:
                    return self.stdin_code(cmd, prev, depth)
                if "\0" in path and cmd["psubs"]:
                    return self.psub_code(cmd, depth)
                return self.run_file(path, depth, search=True)
            return self.stdin_code(cmd, prev, depth)
        finally:
            self.cwd, self.alt, self.literal_hash, self.uncertain, self.cwd_unsure = saved, alt, hashes, unsure, maybe

    def startup_files(self, prog, args, env, depth):
        """Startup files the shell reads: --rcfile/--init-file, and for an interactive or login shell (zsh: any
        shell) the files under HOME or ZDOTDIR when the command sets those, or writes the file earlier on."""
        rc, interactive, login = [], False, False
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("--rcfile", "--init-file") and i + 1 < len(args):
                rc.append(args[i + 1])
                i += 2
                continue
            if a.startswith(("--rcfile=", "--init-file=")):
                rc.append(a.split("=", 1)[1])
            elif a == "--login":
                login = True
            elif a in ("--", "-") or not a.startswith(("-", "+")):
                break
            elif not a.startswith("--") and a.startswith("-"):
                interactive = interactive or "i" in a[1:]
                login = login or "l" in a[1:]
                if a[-1] in "oO" and len(a) > 1:
                    i += 1
                if "c" in a[1:]:
                    break
            i += 1
        for f in rc:
            r = self.run_file(f, depth)
            if r:
                return r
        moved = [v for v in ("HOME", "ZDOTDIR") if v in env]
        home = env.get("HOME") if "HOME" in env else os.environ.get("HOME", "")
        names = []
        if prog == "zsh":
            names = [(".zshenv", "ZDOTDIR")]
            names += [(".zprofile", "ZDOTDIR"), (".zlogin", "ZDOTDIR")] if login else []
            names += [(".zshrc", "ZDOTDIR")] if interactive else []
        elif prog == "bash":
            if login:
                names = [(".bash_profile", None), (".bash_login", None), (".profile", None)]
            elif interactive and not rc:
                names = [(".bashrc", None)]
        elif login:
            names = [(".profile", None)]
        for name, var in names:
            d = env.get(var) if var and var in env else home
            d = self.resolve(d) if d else d
            if d is None:
                return UNCHECKED + "the shell reads startup files from %s, which is known only when the command " \
                    "runs" % ("$" + (var if var and var in env else "HOME"))
            if not d:
                continue
            f = os.path.normpath(os.path.join(self.path(d), name))
            if moved or f in self.written:
                r = self.run_file(f, depth, missing_ok=True)
                if r:
                    return r
        return None

    def source(self, args, cmd, prev, depth):
        a = list(args)
        while a and a[0] in ("--", "-p"):
            if a.pop(0) == "-p" and a:
                a.pop(0)  # bash 5.3: source -p PATH FILE
        if not a:
            return None
        target = a[0]
        if target in STDIN_PATHS:
            return self.stdin_code(cmd, prev, depth)
        if "\0" in target and cmd["psubs"]:
            return self.psub_code(cmd, depth)
        return self.run_file(target, depth, search="/" not in target)

    def xargs(self, prog, args, meta):
        """xargs, parallel and find -exec give the program words from their input that the guard cannot see."""
        rep = meta.get("replace")
        why = "xargs (or find -exec) gives %s arguments from its input, which the guard cannot check" % prog
        pos = [a for a in args if not a.startswith("-")]
        if prog in ("supabase", "vercel", "vc", "wrangler", "wrangler2", "cf-wrangler", "fastlane", "xcrun", "altool",
                    "eval", "source", ".") or \
                prog in SCRIPT_RUNNERS or prog.endswith((".mjs", ".js", ".cjs", ".ts", ".sh", ".bash")):
            return why
        if prog == "git" and (not pos or "push" in args or "send-pack" in args or "-c" in args):
            return why
        if prog == "gh" and (not pos or pos[0] in ("api", "release", "alias") or pos[:2] == ["workflow", "run"]):
            return why
        if prog in ("curl", "wget", "http", "https", "xh", "xhs", "curlie") and any(
                re.match(r"^(-X|--request|-d|--data|-F|--form|-T|--upload-file|--json|--post|--method|--body)", a) or
                a.upper() in ("POST", "PUT", "PATCH", "DELETE") for a in args):
            return why
        if prog in SHELLS:
            script, path = shell_args(args)
            if script is None:
                return why
            if (rep and rep in script) or re.search(r"\$(\{?[0-9@*#]|\{)", script):
                return why
        return None

    def find_exec(self, args, depth):
        i = 0
        while i < len(args):
            if args[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                while j < len(args) and args[j] not in (";", "+"):
                    j += 1
                if j > i + 1:
                    r = self.check_command(blank_cmd(args[i + 1:j]), None, depth + 1, via="find")
                    if r:
                        return r
                i = j + 1
            else:
                i += 1
        return None

    # ---- rules ------------------------------------------------------------------------------------

    def git(self, args, ctx):
        env, depth = ctx["env"], ctx["depth"]
        cwd, gd, wt = self.cwd, env.get("GIT_DIR"), env.get("GIT_WORK_TREE")
        config, cdirs, i = config_pairs(env), [], 0
        if env.get("GIT_EXEC_PATH"):
            return "GIT_EXEC_PATH makes git run commands from another directory"
        while i < len(args):
            a = args[i]
            if a == "-C" and i + 1 < len(args):
                cdirs.append(args[i + 1])
                i += 2
            elif a == "-c" and i + 1 < len(args):
                k, eq, v = args[i + 1].partition("=")
                config.append((k, v if eq else "true"))
                i += 2
            elif a == "--config-env" or a.startswith("--config-env="):
                spec = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                k, _, var = spec.partition("=")
                config.append((k, env.get(var)))
                i += 1 if "=" in a else 2
            elif a in ("--git-dir", "--work-tree") and i + 1 < len(args):
                if a == "--git-dir":
                    gd = args[i + 1]
                else:
                    wt = args[i + 1]
                i += 2
            elif a.startswith("--git-dir="):
                gd = a.split("=", 1)[1]
                i += 1
            elif a.startswith("--work-tree="):
                wt = a.split("=", 1)[1]
                i += 1
            elif a.startswith("--exec-path="):
                return "git --exec-path=<dir> runs git commands from that directory"
            elif a in ("--namespace", "--super-prefix") and i + 1 < len(args):
                i += 2
            elif a.startswith("-"):
                i += 1
            else:
                break
        # The repository is unknown when the working directory is (a cd to a directory known only at run time)
        # and no absolute -C/--git-dir/--work-tree names it, or when one of those is itself known only at run time.
        unknown, bad, named = self.uncertain, False, False
        rels = []
        for c in cdirs:
            r = self.resolve(c)
            if r is None:
                bad = True
                break
            if os.path.isabs(os.path.expanduser(r)):
                unknown, named, rels = False, True, []
            else:
                rels.append(r)
            cwd = self.path(r, cwd)
        paths, raw = [], []
        for k, v in enumerate((gd, wt)):
            r = self.resolve(v) if v else None
            if v and r is None:
                bad = True
            elif r is not None and k == 0 and os.path.isabs(os.path.expanduser(r)):
                unknown, named = False, True  # an absolute --git-dir names the repository
            raw.append(r)
            paths.append(self.path(r, cwd) if r is not None else None)
        gd, wt = paths
        unknown = unknown or bad
        # After a cd that may not have run, the repository is the one here or the same one from each directory
        # the cd may have moved the shell to.
        amb = self.cwd_unsure and not named and not unknown
        cands = [(cwd, gd, wt)]
        if amb:
            for a in sorted(self.alt):
                c2 = a
                for r in rels:
                    c2 = self.path(r, c2)
                cands.append((c2,) + tuple(self.path(r, c2) if r is not None else None for r in raw))
        if i >= len(args):
            return None
        sub, rest = args[i], args[i + 1:]
        aliases, cfg = {}, {"follow": False, "refspecs": [], "every": False, "mode": None, "unknown": unknown,
                            "amb": amb, "cands": cands}
        for key, value in config:
            k = key.strip().lower()
            if k.startswith("alias."):
                aliases[k[6:]] = value
            elif k.startswith(("include.", "includeif.")):
                return "git configuration %s loads settings the guard cannot check" % key
            elif k == "core.hookspath":
                if value not in ("", "/dev/null"):
                    return "git configuration core.hooksPath runs hook scripts from %s" % value
            elif k == "push.followtags":
                cfg["follow"] = truthy(value)
            elif k == "push.default":
                cfg["mode"] = "?" if value is None else value.strip().lower()
                if cfg["mode"] == "matching":
                    cfg["every"] = True
            elif re.match(r"^remote\..+\.push$", k):
                cfg["refspecs"].append(value or "*")
            elif re.match(r"^remote\..+\.mirror$", k) and truthy(value):
                cfg["every"] = True
            elif GIT_CMD_CONFIG.match(k):
                if value is None:
                    return "git configuration %s comes from a variable the guard cannot see" % key
                r = self.nested(value.lstrip("!"), depth)
                if r:
                    return r
        expanded = set()
        while sub.lower() in aliases and sub.lower() not in expanded:
            expanded.add(sub.lower())
            v = aliases[sub.lower()]
            if v is None:
                return "git alias %s comes from a variable the guard cannot see" % sub
            if v.startswith("!"):
                return self.nested(v[1:] + " " + " ".join(rest), depth)
            cmds = scan(v)[0]
            parts = cmds[0]["words"] if cmds else []
            if not parts:
                return None
            sub, rest = parts[0], parts[1:] + rest
        for key, value in config:
            m = re.match(r"(?i)^url\.(ext::.*)\.(push)?insteadof$", key.strip())
            for url in ([value] if (value or "").startswith("ext::") else []) + ([m.group(1)] if m else []):
                r = self.nested(ext_command(url), depth)  # an ext:: URL, or one a URL is rewritten to
                if r:
                    return r
        for code in git_option_code(sub, rest):
            r = self.nested(code, depth)
            if r:
                return r
        self.note_refs(sub, rest)
        self.note_config(sub, rest, (cwd, gd, wt), unknown)
        if sub in ("push", "send-pack"):
            return self.push(rest, (cwd, gd, wt), cfg, ctx["fixed"] or bool(cdirs or gd or wt))
        return None

    def push(self, args, repo, cfg, fixed):
        force = delete = dry = tags_only = False
        follow, every = cfg["follow"], cfg["every"]
        explicit_repo = False
        pos, i = [], 0
        while i < len(args):
            a = args[i]
            if a == "--":
                pos.extend(args[i + 1:])
                break
            if a.startswith("--"):
                name = a.split("=", 1)[0]
                opts, neg = push_option(name)
                sure = len(opts) == 1
                for o in opts:
                    if o == "--force":
                        force = (not neg) if sure else True
                    elif o in ("--force-with-lease", "--force-if-includes") and not neg:
                        force = True
                    elif o in ("--all", "--mirror", "--branches"):
                        every = (not neg) if sure else True
                    elif o == "--delete":
                        delete = (not neg) if sure else delete
                    elif o == "--dry-run" and sure:
                        dry = not neg
                    elif o == "--tags":
                        tags_only = (not neg) if sure else True
                    elif o == "--follow-tags":
                        follow = (not neg) if sure else True
                if sure and opts[0] == "--repo":
                    explicit_repo = True
                if sure and opts[0] in ("--repo", "--receive-pack", "--exec", "--push-option") and "=" not in a:
                    i += 1
            elif a.startswith("-") and len(a) > 1:
                cluster = a[1:]
                for k, ch in enumerate(cluster):
                    if ch == "f":
                        force = True
                    elif ch == "d":
                        delete = True
                    elif ch == "n":
                        dry = True
                    elif ch == "o":
                        if k == len(cluster) - 1:
                            i += 1
                        break
            else:
                pos.append(a)
            i += 1
        if dry:
            return None
        if force:
            return "force push"
        if every:
            return "push of every branch (--all/--mirror/--branches includes the default branch)"
        named = pos if explicit_repo else pos[1:]
        if not named and cfg["refspecs"] and not tags_only:
            return UNCHECKED + "a remote.<name>.push refspec is set for this git push (-c), so the branches a " \
                "bare git push updates are known only when it runs; " + BY_NAME
        refspecs = named + cfg["refspecs"]
        for r in refspecs:
            body = r[1:] if r.startswith("+") else r
            if r.startswith("+"):
                return "force push"
            if body == ":":
                return "matching push (includes the default branch)"
            src, _c, dst = body.partition(":")
            dst = dst or src
            if "*" in body and not (src.startswith("refs/heads/") and dst.startswith("refs/heads/") and not any(
                    fnmatch.fnmatchcase(b, dst[len("refs/heads/"):]) for b in DEFAULT_BRANCHES)):
                return "push of the refspec pattern %s (it can include tags and the default branch)" % r
        if cfg.get("amb"):
            heads = (not named and not tags_only) or any(
                r.split(":", 1)[-1].lstrip("+") in ("HEAD", "@") or
                r.split(":", 1)[-1].startswith(("HEAD~", "HEAD^", "@{", "@~", "@^")) for r in refspecs)
            if heads:
                return UNCHECKED + "a cd earlier in this line may or may not run (after || or &, or inside if, " \
                    "while, until, for, select, case, a function body or coproc), so the repository this git push " \
                    "runs in, and the branch HEAD names there, are known only when it runs; " + BY_NAME
            rps = cfg["cands"]
        else:
            rps = self.repos(repo, fixed)
        for rp in rps:
            r = self.push_in(rp, refspecs, delete, tags_only, follow, cfg)
            if r:
                return r
        return None

    def name_kind(self, repo, name):
        if name.startswith(("refs/tags/", "tags/")):
            return "tag"
        if name.startswith(("refs/heads/", "heads/")) or name in ("HEAD", "@") or name.startswith(("HEAD~", "HEAD^", "@{", "@~", "@^")):
            return "branch"
        if name in self.created_tags or self.is_ref(repo, "refs/tags/" + name):
            return "tag"
        if name in self.created_branches or self.is_ref(repo, "refs/heads/" + name):
            return "branch"
        return "unknown"

    def push_in(self, repo, refspecs, delete, tags_only, follow, cfg):
        if cfg.get("unknown"):
            return self.push_unknown(refspecs, delete, tags_only, follow)
        heads = self.head_candidates(repo)
        # A tag push starts a release where a workflow runs on tag pushes (waraqa, fasih-app).
        wf = self.tag_workflow(repo) if not delete and (tags_only or follow or refspecs) else None
        if wf:
            if tags_only or follow:
                return "push of tags while %s runs on tag pushes (a release trigger)" % wf
            for r in refspecs:
                src, colon, dst = r.lstrip("+").partition(":")
                if colon and not src:
                    continue  # :dst deletes a ref
                if colon and dst.startswith("refs/tags/"):
                    return "push of tag %s while %s runs on tag pushes (a release trigger)" % (dst, wf)
                if colon and dst.startswith("refs/heads/"):
                    continue
                kind = self.name_kind(repo, src)
                if kind == "tag":
                    return "push of tag %s while %s runs on tag pushes (a release trigger)" % (src, wf)
                if kind == "unknown":
                    return ("push of %s, which is not a local branch (it may be a tag), while %s runs on tag "
                            "pushes (a release trigger)" % (src.replace("\0", "$(...)"), wf))
        for r in refspecs:
            dst = r.split(":", 1)[1] if ":" in r else r
            if dst in ("HEAD", "@"):
                r = self.head_verdict(repo, heads, delete, "the branch HEAD names")
                if r:
                    return r
                continue
            for prefix in ("refs/heads/", "heads/"):
                if dst.startswith(prefix):
                    dst = dst[len(prefix):]
                    break
            if dst in DEFAULT_BRANCHES:
                return "delete of the default branch" if delete else "push to the default branch"
        if not refspecs and not tags_only:
            r = self.head_verdict(repo, heads, delete, "the branch a bare git push updates")
            if r:
                return r
            if self.git_q(repo, "config", "--get-regexp", r"^remote\..*\.push$")[1]:
                return UNCHECKED + "a remote.<name>.push refspec is configured in this repository, so the branches " \
                    "a bare git push updates are known only when it runs; " + BY_NAME
            for cur in heads:
                r = self.bare_push(repo, cur, cfg)
                if r:
                    return r
        return None

    def head_candidates(self, repo):
        """Every branch HEAD may name when the push runs: the one checked out now, and each branch an earlier
        command in the line may have moved it to in this repository (or in one known only at run time). A checkout
        can fail or not run at all, so none of them replaces the branch checked out now."""
        top = self.git_q(repo, "rev-parse", "--show-toplevel")[1] or None
        heads = [self.branch(repo)]
        for root, name in self.line_heads:
            if (root is None or root == top) and name not in heads:
                heads.append(name)
        return heads

    def head_writes(self, repo):
        """A file written earlier in the line inside a .git directory or the hooks directory (a hook, the config,
        HEAD itself), which can move HEAD when a later git command runs."""
        hooks = self.git_q(repo, "rev-parse", "--path-format=absolute", "--git-path", "hooks")[1]
        hooks = os.path.normpath(hooks) if hooks and os.path.isabs(hooks) else None
        for f in self.written:
            if ".git" in f.split(os.sep) or (hooks and (f == hooks or f.startswith(hooks + os.sep))):
                return f
        return None

    def head_verdict(self, repo, heads, delete, what):
        """The verdict on a push of HEAD (HEAD, @ or a bare push) given the branches HEAD may name."""
        why = self.head_unknown
        f = None if why else self.head_writes(repo)
        if f:
            why = "a command earlier in this line writes %s, which can move HEAD" % f
        if not why and "?" in heads:
            why = "an earlier git command in this line moves HEAD to a branch the guard cannot name"
        if why:
            return UNCHECKED + why + ", so %s is known only when it runs; %s" % (what, BY_NAME)
        defaults = self.repo_defaults(repo)
        hit = [h for h in heads if h in defaults]
        if hit:
            verb = "delete of the default branch" if delete else "push to the default branch"
            return "%s (HEAD names %s now or may name it when the push runs; %s)" % (verb, hit[0], BY_NAME)
        return None

    def repo_defaults(self, repo):
        """main, master and the default branch each remote's HEAD names (refs/remotes/<remote>/HEAD)."""
        out = set(DEFAULT_BRANCHES)
        refs = self.git_q(repo, "for-each-ref", "--format=%(refname) %(symref)", "refs/remotes/")[1]
        for line in refs.splitlines():
            name, _sp, target = line.partition(" ")
            if name.endswith("/HEAD") and target.startswith("refs/remotes/"):
                parts = target[len("refs/remotes/"):].split("/", 1)
                if len(parts) == 2:
                    out.add(parts[1])
        return out

    def bare_push(self, repo, cur, cfg):
        """A bare git push while cur is checked out (head_verdict has judged cur itself)."""
        # push.default=upstream (or tracking) sends the branch to its upstream, which a worktree made from
        # origin/main tracks: then the push lands on main.
        mode = cfg.get("mode")
        if mode is None:
            mode = None if self.pd_changed else (self.git_q(repo, "config", "--get", "push.default")[1].lower()
                                                 or "simple")
        if mode is None or mode == "?":
            return UNCHECKED + "push.default is set earlier in this command or by a variable the guard cannot " \
                "see, so the branch a bare git push updates is known only when it runs"
        if mode in ("upstream", "tracking") and cur:
            if cur in self.upstream_changed or cur in self.created_branches or "*" in self.upstream_changed:
                return UNCHECKED + "the upstream of %s is set earlier in this command, so where git push " \
                    "(push.default=%s) sends it is known only when it runs" % (cur, mode)
            merge = self.git_q(repo, "config", "--get", "branch.%s.merge" % cur)[1]
            if merge.startswith("refs/heads/"):
                merge = merge[len("refs/heads/"):]
            if merge in DEFAULT_BRANCHES:
                return "push to the default branch (push.default=%s sends %s to its upstream %s)" % (
                    mode, cur, merge)
        return None

    def push_unknown(self, refspecs, delete, tags_only, follow):
        """A push from a repository known only when it runs (cd "$(...)", git -C "$VAR" with an unset variable):
        only what the command itself names can be checked."""
        why = "the repository this git push runs in is known only when the command runs"
        if not refspecs and not tags_only:
            return UNCHECKED + why + ", so the branch it pushes cannot be checked; " + BY_NAME
        if (tags_only or follow) and not delete:
            return UNCHECKED + why + ", and it pushes tags (a release trigger where a workflow runs on tags)"
        for r in refspecs:
            src, colon, dst = r.lstrip("+").partition(":")
            dst = dst if colon else src
            if dst in ("HEAD", "@") or dst.startswith(("HEAD~", "HEAD^", "@{", "@~", "@^")):
                return UNCHECKED + why + ", so the branch HEAD names cannot be checked; " + BY_NAME
            if dst.startswith(("refs/tags/", "tags/")) and not delete:
                return UNCHECKED + why + ", and it pushes the tag " + dst
            name = dst[len("refs/heads/"):] if dst.startswith("refs/heads/") else dst
            if name in DEFAULT_BRANCHES:
                return "delete of the default branch" if delete else "push to the default branch"
            if not delete and not dst.startswith("refs/heads/") and name not in self.created_branches and \
                    not (colon and src == ""):
                return UNCHECKED + why + ", so the guard cannot tell whether %s is a branch or a tag" % \
                    name.replace("\0", "$(...)")
        return None

    def supabase(self, args, ctx):
        toks = positionals(args, ("--project-ref", "--workdir", "--profile", "-o", "--output", "--db-url",
                                  "--password", "-p", "--network-id", "--dns-resolver", "--env-file",
                                  "--import-map", "--schema", "-s"))
        toks = ["migration" if t == "migrations" else t for t in toks]  # the CLI's alias (cmd/migration.go)
        remote = flag(args, "--linked", "--db-url")
        if toks[:1] == ["bootstrap"]:
            return "supabase bootstrap (it creates a Supabase project)"
        if has_seq(toks, "functions", "deploy"):
            return "supabase functions deploy"
        if has_seq(toks, "functions", "delete"):
            return "supabase functions delete"
        if has_seq(toks, "secrets", "set") or has_seq(toks, "secrets", "unset"):
            return "supabase secrets write"
        if has_seq(toks, "db", "push") and not safe_flag(args, ("--dry-run",)):
            return "remote database migration (supabase db push)"
        if has_seq(toks, "db", "reset") and remote:
            return "remote database reset"
        if has_seq(toks, "migration", "up") and remote:
            return "remote database migration (supabase migration up)"
        if has_seq(toks, "migration", "repair") and not safe_flag(args, ("--local",)):
            return "remote migration-ledger repair"
        if has_seq(toks, "config", "push"):
            return "remote project config push"
        if has_seq(toks, "projects", "delete"):
            return "project delete"
        local = safe_flag(args, ("--local",))
        if toks[:2] in (["db", "query"], ["test", "db"], ["migration", "squash"], ["migration", "down"]) and remote:
            return "SQL or migration change on the linked or remote database (supabase %s %s)" % tuple(toks[:2])
        if toks[:2] == ["seed", "buckets"] and remote:
            return "storage seeding of the linked project"
        if toks[:2] == ["db", "pull"] and not (local or safe_flag(args, ("--declarative",))):
            return "supabase db pull (it can record migrations in the remote migration history)"
        if toks[:1] == ["pull"] and not safe_flag(args, ("--dry-run",)):
            return "supabase pull (it can update the remote migration history)"
        if toks[:1] == ["storage"] and toks[1:2] in (["rm"], ["mv"], ["cp"]) and not local:
            return "Storage write on the linked project (supabase storage %s)" % toks[1]
        if toks[:1] == ["notebooks"] and toks[1:2] == ["push"]:
            return "remote notebooks push"
        for group, subs in SUPABASE_REMOTE_WRITES.items():
            if toks[:1] == [group] and len(toks) > 1 and toks[1] in subs:
                return "Supabase project change (supabase %s %s)" % (group, toks[1])
        return None

    def vercel(self, args, ctx):
        toks0 = positionals(args, ("--scope", "-S", "--token", "-t", "--cwd", "--local-config", "-A", "--global-config", "-Q", "--team", "-T"))
        if toks0[:1] in (["redeploy"], ["remove"], ["rm"]):
            return "Vercel production change (vercel %s)" % toks0[0]
        for group, subs in VERCEL_WRITES.items():
            if toks0[:1] == [group] and len(toks0) > 1 and toks0[1] in subs:
                return "Vercel project change (vercel %s %s)" % (group, toks0[1])
        if flag(args, "--prod", "--production"):
            return "Vercel production deploy"
        for k, a in enumerate(args):
            if a == "--target" and k + 1 < len(args) and args[k + 1] == "production":
                return "Vercel production deploy"
            if a == "--target=production":
                return "Vercel production deploy"
        toks = positionals(args, ("--scope", "-S", "--token", "-t", "--cwd", "--local-config", "-A", "--global-config", "-Q", "--team", "-T"))
        if toks[:1] in (["promote"], ["rollback"]):
            return "Vercel production change (%s)" % toks[0]
        if toks[:1] == ["alias"] and toks[1:2] in (["set"], ["rm"], ["remove"]):
            return "Vercel alias change"
        return None

    def wrangler(self, args, ctx):
        toks = positionals(args, ("--env", "-e", "--config", "-c", "--name", "--cwd", "--compatibility-date", "--account-id"))
        dry = safe_flag(args, ("--dry-run",), yargs=True)
        remote = flag(args, "--remote")
        if toks[:1] in (["deploy"], ["publish"]) and not dry:
            return "Cloudflare Worker deploy"
        if toks[:2] == ["versions", "deploy"] and not dry:
            return "Cloudflare Worker deploy"
        if toks[:1] == ["secret"] and toks[1:2] in (["put"], ["bulk"], ["delete"]):
            return "Cloudflare secret write"
        if toks[:2] == ["versions", "secret"] and toks[2:3] in (["put"], ["bulk"], ["delete"]):
            return "Cloudflare secret write"
        if toks[:2] == ["d1", "execute"] and remote:
            return "remote D1 database write"
        if toks[:3] == ["d1", "migrations", "apply"] and remote:
            return "remote D1 migration"
        if toks[:1] in (["delete"], ["rollback"]) or toks[:2] in (["versions", "rollback"], ["triggers", "deploy"],
                                                                   ["deployments", "rollback"]):
            return "Cloudflare Worker change (wrangler %s)" % " ".join(toks[:2] if toks[0] != "delete" else toks[:1])
        if toks[:1] == ["pages"]:
            branch = None
            for k, a in enumerate(args):
                if a == "--branch" and k + 1 < len(args):
                    branch = args[k + 1]
                elif a.startswith("--branch="):
                    branch = a.split("=", 1)[1]
            if toks[1:2] in (["deploy"], ["publish"]) and (branch is None or branch in DEFAULT_BRANCHES + ("production",)):
                return "Cloudflare Pages deploy (production unless --branch names a preview branch)"
            if toks[1:3] in (["secret", "put"], ["secret", "bulk"], ["secret", "delete"]):
                return "Cloudflare Pages secret write"
            if toks[1:3] in (["project", "delete"], ["deployment", "delete"]):
                return "Cloudflare Pages delete"
        kv = [t.replace(":", " ") for t in toks[:3]]
        kv = " ".join(kv).split()
        if kv[:1] in (["kv"], ["r2"]) and any(t in ("put", "delete", "bulk", "create") for t in kv[1:3]) and \
                not safe_flag(args, ("--local", "--preview"), yargs=True):
            return "Cloudflare %s write (remote unless --local)" % kv[0].upper()
        if kv[:2] in (["d1", "delete"], ["queues", "delete"]) or (kv[:1] == ["r2"] and kv[1:3] == ["bucket", "delete"]):
            return "Cloudflare resource delete"
        return None

    def node_script(self, args):
        dry = safe_flag(args, ("--dry-run",), yargs=True)
        for a in args:
            if a.startswith("-"):
                continue
            b = base(a)
            # A pattern (deploy-edge-fn?mjs) counts as every guarded script it could match.
            for b in [n for n in NODE_SCRIPTS if fnmatch.fnmatchcase(n, b)] if any(ch in b for ch in "*?[") else [b]:
                if b in ("deploy-edge-fn.mjs", "deploy-changed-edge-fns.mjs"):
                    return "Edge Function deploy (%s)" % b
                if b == "deploy-edge-fn-mgmt.mjs" and not dry:
                    return "Edge Function deploy (deploy-edge-fn-mgmt.mjs without --dry-run)"
                if b == "manage.mjs" and any(x in ("fn:deploy", "env:set") for x in args):
                    return "manage.mjs %s" % ("fn:deploy" if "fn:deploy" in args else "env:set")
                if b == "workflow.mjs" and any(x in ("deploy", "promote") for x in args):
                    return "workflow.mjs deploy/promote (pushes to the production branch)"
                if b == "submit.mjs":
                    return "App Store submission (submit.mjs)"
        return None

    def aux_text(self, p, ctx, what):
        """(text, problem) of a file a program reads options, URLs or a crontab from ("-": standard input)."""
        cmd, prev = ctx.get("cmd"), ctx.get("prev")
        if p == "-" or p in STDIN_PATHS:
            parts = list(cmd["heredocs"] + cmd["herestrings"]) if cmd else []
            for op, target in (cmd["redirs"] if cmd else []):
                if op == "<":
                    t, problem = self.aux_text(target, ctx, what)
                    if problem:
                        return None, problem
                    parts.append(t)
            if prev is not None and cmd and cmd["sep"] == "|":
                pw = unwrap(prev["words"], [])
                if pw and base(pw[0]) in ("echo", "printf"):
                    parts.append(printed(pw[1:]))
                elif pw and base(pw[0]) == "cat" and len(pw) == 1:
                    parts += prev["heredocs"] + prev["herestrings"]
                else:
                    return None, UNCHECKED + "%s comes from standard input, which the guard cannot see" % what
            return "\n".join(parts), None
        q = self.resolve(p)
        if q is None:
            return None, UNCHECKED + "%s (%s) is known only when the command runs" % (what, p.replace("\0", "$(...)"))
        f = os.path.normpath(self.path(q))
        if f in self.written:
            c = self.written[f]
            if isinstance(c, tuple):
                f = c[1]
            elif c is None:
                return None, UNCHECKED + "%s (%s) is written earlier in this command by a program whose output " \
                    "the guard cannot see" % (what, p)
            else:
                return c, None
        try:
            if not os.path.exists(f):
                if self.unknown_writer:
                    return None, UNCHECKED + "%s (%s) was not found, and an earlier command in the line may " \
                        "create it" % (what, p)
                return "", None
            full = os.path.realpath(f)
            if full == "/dev/null":
                return "", None
            if not os.path.isfile(full) or os.path.getsize(full) > MAX_SCRIPT_BYTES:
                return None, UNCHECKED + "%s (%s) is not a regular file of at most %d KiB" % (
                    what, p, MAX_SCRIPT_BYTES // 1024)
            with open(full, "rb") as fh:
                return fh.read().decode("utf-8", "replace"), None
        except Exception:
            return None, UNCHECKED + "%s (%s) cannot be read" % (what, p)

    def subst(self, word, env):
        """The word with $VAR and ${VAR} replaced where the value is known (this command, then the environment)."""
        def var(m):
            name = m.group(1) or m.group(2)
            value = env.get(name, os.environ.get(name))
            return m.group(0) if value is None else value
        return re.sub(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", var, word)

    def curl_args(self, args, ctx):
        """The arguments plus what curl also reads: -K/--config files (nested ones too), a .curlrc (unless
        -q/--disable comes first) and --variable values taken from the environment or a file."""
        env = ctx["env"]
        out, problem = list(args), None
        if not (args and args[0] in ("-q", "--disable")):
            for var in ("CURL_HOME", "XDG_CONFIG_HOME", "HOME"):
                d = env.get(var, os.environ.get(var))
                if not d:
                    continue
                d = self.resolve(d)
                if d is None:
                    return out, UNCHECKED + "curl reads a .curlrc from $%s, which is known only when the command " \
                        "runs" % var
                f = os.path.normpath(os.path.join(self.path(d), ".curlrc"))
                if var in env or f in self.written:
                    text, problem = self.aux_text(f, ctx, "the curl config file")
                    if problem:
                        return out, problem
                elif os.path.isfile(f):
                    try:
                        with open(f, "rb") as fh:
                            text = fh.read(MAX_SCRIPT_BYTES).decode("utf-8", "replace")
                    except Exception:
                        text = ""
                else:
                    text = ""
                out += curl_config_args(text)
        seen, k = 0, 0
        while k < len(out) and seen < 16:
            a = out[k]
            target = None
            if a in ("-K", "--config") and k + 1 < len(out):
                target = out[k + 1]
            elif a.startswith("--config="):
                target = a.split("=", 1)[1]
            elif re.match(r"^-[A-Za-z]*K", a) and not a.startswith("--"):
                rest = a[a.index("K") + 1:]
                target = rest or (out[k + 1] if k + 1 < len(out) else None)
            elif a == "--variable" and k + 1 < len(out):
                v = out[k + 1]
                if v.startswith("%"):
                    name = re.split(r"[=@\[]", v[1:], 1)[0]
                    out.append(env.get(name, os.environ.get(name, "")))
                elif "@" in v and "=" not in v.split("@", 1)[0]:
                    text, problem = self.aux_text(v.split("@", 1)[1], ctx, "a curl --variable file")
                    if problem:
                        return out, problem
                    out.append(text)
            if target is not None:
                seen += 1
                text, problem = self.aux_text(target, ctx, "the curl config file")
                if problem:
                    return out, problem
                out += curl_config_args(text)
            k += 1
        return out, None

    def wget_pairs(self, args, ctx):
        """(name, value) settings wget uses, names folded (post-data, post_data -> postdata): options, -e
        commands, a --config/WGETRC/~/.wgetrc file, and the URLs of -i FILE as ("url", ...)."""
        env = ctx["env"]
        pairs, problem, k = [], None, 0
        files = []  # (path, read even when it is missing or unreadable)
        if not any(a == "--no-config" for a in args):
            rc = env.get("WGETRC") or os.environ.get("WGETRC")
            home = env.get("HOME", os.environ.get("HOME"))
            if rc:
                files.append((rc, "WGETRC" in env))
            elif home:
                files.append((os.path.join(home, ".wgetrc"), "HOME" in env))
        while k < len(args):
            a = args[k]
            nxt = args[k + 1] if k + 1 < len(args) else ""
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                fold = re.sub(r"[-_]", "", name.lower())
                if not eq and fold in WGET_VALUE:
                    val, k = nxt, k + 1
                if fold == "config":
                    files.append((val, True))
                elif fold == "execute":
                    pairs += rc_pairs(val)
                elif fold == "inputfile":
                    text, problem = self.aux_text(val, ctx, "the wget input file")
                    pairs += [("url", u) for u in (text or "").split()]
                else:
                    pairs.append((fold, val))
            elif a.startswith("-") and len(a) > 1:
                for j, ch in enumerate(a[1:]):
                    if ch in "eiaoOPUTtwQlADRIXYB":
                        val = a[j + 2:] or nxt
                        if not a[j + 2:]:
                            k += 1
                        if ch == "e":
                            pairs += rc_pairs(val)
                        elif ch == "i":
                            text, problem = self.aux_text(val, ctx, "the wget input file")
                            pairs += [("url", u) for u in (text or "").split()]
                        break
            else:
                pairs.append(("url", a))
            k += 1
        for f, strict in files:
            q = self.resolve(f)
            if strict or q is None or os.path.normpath(self.path(q)) in self.written:
                text, prob = self.aux_text(f, ctx, "the wget config file")
                problem = problem or prob
            else:
                try:
                    with open(self.path(q), "rb") as fh:
                        text = fh.read(MAX_SCRIPT_BYTES).decode("utf-8", "replace")
                except Exception:
                    text = ""
            pairs += rc_pairs(text or "")
        return pairs, problem

    def http_service(self, words, env):
        """The guarded API a request may reach: a guarded host anywhere in its words (after percent escapes,
        letter case, a port or user info, and in curl --connect-to, --resolve or a Host: header), or in a URL
        that curl's {a,b} / [a-z] globbing could expand to one."""
        for a in words:
            for v in dict.fromkeys((a, self.subst(a, env))):
                t = norm_url_text(v)
                for host, name in GUARDED_HOSTS.items():
                    if host in t:
                        return name
                if "api.github.com" in t and re.search(r"/(git/refs|releases)(/|\?|#|$)", t):
                    return "GitHub API (tags, refs or releases)"
                if any(ch in v for ch in "{[") and URLISH.match(v):
                    for hp in host_patterns(v):
                        if "." not in hp or not re.search(r"[a-z]", hp):
                            continue
                        for host, name in GUARDED_HOSTS.items():
                            if fnmatch.fnmatchcase(host, hp):
                                return name
                        if fnmatch.fnmatchcase("api.github.com", hp) and re.search(r"(git/refs|releases)", t):
                            return "GitHub API (tags, refs or releases)"
        return None

    def http(self, prog, args, ctx):
        problem, pairs = None, []
        if prog == "curl":
            args, problem = self.curl_args(list(args), ctx)
        elif prog == "wget":
            pairs, problem = self.wget_pairs(list(args), ctx)
        if problem and prog == "curl":
            return problem
        service = self.http_service(list(args) + [v for _n, v in pairs], ctx["env"])
        if not service:
            return problem  # a wget file the guard cannot read may name a guarded API
        write = False
        if prog == "curl":
            method, data, get = None, False, False
            i = 0
            while i < len(args):
                a = args[i]
                if a.startswith("--"):
                    name, _, val = a.partition("=")
                    if name == "--request":
                        method = val or (args[i + 1] if i + 1 < len(args) else "")
                        i += 0 if val else 1
                    elif name in ("--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
                                  "--form", "--form-string", "--json", "--upload-file"):
                        data = True
                    elif name == "--get":
                        get = True
                elif a.startswith("-") and len(a) > 1:
                    cluster = a[1:]
                    for k, ch in enumerate(cluster):
                        if ch in "XdFT":
                            val = cluster[k + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                            if ch == "X":
                                method = val
                            else:
                                data = True
                            if not cluster[k + 1:]:
                                i += 1
                            break
                        if ch == "G":
                            get = True
                        if ch in "HoumAebcrwKxEDUYyzQtCP":
                            if not cluster[k + 1:]:
                                i += 1
                            break
                i += 1
            if method:
                write = method.upper() not in ("GET", "HEAD", "OPTIONS")
            else:
                write = data and not get
        elif prog == "wget":
            write = any(n in ("postdata", "postfile", "bodydata", "bodyfile") for n, _v in pairs) or \
                any(n == "method" and v.strip().upper() not in ("", "GET", "HEAD") for n, v in pairs)
            if problem and not write:
                return problem
        else:  # httpie / xh
            pos = [a for a in args if not a.startswith("-")]
            if pos and pos[0].upper() in ("POST", "PUT", "PATCH", "DELETE"):
                write = True
            elif any(re.match(r"^[^=:/@]+(:=|=|@)", a) for a in pos[1:] if not URLISH.match(a)):
                write = not (pos and pos[0].upper() in ("GET", "HEAD"))
        return ("HTTP write to the %s" % service) if write else None

    def gh(self, args, ctx):
        env = ctx["env"]
        toks = positionals(args, ("-R", "--repo", "-r", "--ref", "-f", "--raw-field", "-F", "--field", "-X", "--method",
                                  "-H", "--header", "--json", "-q", "--jq", "-t", "--template", "--cache", "-p",
                                  "--preview", "--hostname", "--input"))
        explicit = bool(env.get("GH_REPO")) or any(re.match(r"^-[A-Za-z]*R", a) or a.startswith("--repo") for a in args)
        if toks[:2] == ["workflow", "run"] and len(toks) > 2 and PROD_WORKFLOW.search(toks[2]):
            return "owner-dispatched release workflow (gh workflow run %s)" % toks[2]
        if toks[:2] == ["workflow", "run"] and len(toks) > 2 and not re.search(r"[A-Za-z]", toks[2]):
            return "gh workflow run by numeric id (the guard cannot tell whether it names a release workflow)"
        if toks[:2] == ["run", "rerun"]:
            return "gh run rerun (a re-run of a release or deploy run deploys again; the guard cannot tell which " \
                "workflow the run belongs to)"
        if toks[:2] == ["pr", "merge"] and any(a == "--admin" or a.startswith("--admin=") for a in args):
            return "gh pr merge --admin (it bypasses the branch rulesets and required checks)"
        if toks[:2] == ["release", "create"] or (toks[:2] == ["release", "edit"] and "--draft=false" in args):
            wf = None
            for rp in self.repos((self.cwd, None, None), ctx["fixed"]):
                wf = wf or self.tag_workflow(rp, release=True)
            if wf or explicit:
                return "GitHub release (it creates a tag; %s)" % (
                    ("%s runs on tags or releases" % wf) if wf else "the target repository may run a workflow on tags")
        if toks[:2] == ["alias", "set"] and len(toks) > 3:
            if any(a in ("--shell", "-s") for a in args):
                return self.nested(toks[3], ctx["depth"])
            cmds = scan(toks[3])[0]
            return self.gh(cmds[0]["words"], ctx) if cmds and cmds[0]["words"] else None
        if toks[:1] == ["api"]:
            endpoint = re.split(r"[?#]", toks[1] if len(toks) > 1 else "", 1)[0].rstrip("/")
            joined = " ".join(args)
            method = None
            for k, a in enumerate(args):
                if a in ("-X", "--method") and k + 1 < len(args):
                    method = args[k + 1]
                elif a.startswith("--method="):
                    method = a.split("=", 1)[1]
                elif a.startswith("-X") and len(a) > 2:
                    method = a[2:]
            body = any(a.startswith(("-f", "-F")) or a.split("=", 1)[0] in ("--field", "--raw-field", "--input") for a in args)
            write = body or (method is not None and method.upper() not in ("GET", "HEAD"))
            if write and GH_PLACEHOLDER.search(endpoint):
                # gh fills {branch} (and any other placeholder but {owner} and {repo}) from local state, unescaped:
                # a branch named o/r/merges# turns repos/{branch}/... into a merge.
                return UNCHECKED + "the gh api endpoint %s holds a placeholder other than {owner} and {repo}, so " \
                    "the endpoint it writes to is known only when it runs" % endpoint
            if endpoint == "graphql" or endpoint.endswith("/graphql"):
                if re.search(r"(?i)(createref|updateref|deleteref|createrelease|updaterelease|deleterelease|"
                         r"createcommitonbranch|mergebranch|renameref)", joined) \
                        or "--input" in args or "=@" in joined:
                    return "GitHub GraphQL write to refs or releases (or a query the guard cannot read)"
                return None
            if re.search(r"/git/refs\b", joined) and "refs/tags/" in joined:
                return "tag creation through the GitHub API"
            if re.search(r"/git/refs(/|$)", endpoint) and write:
                return "ref write through the GitHub API (git/refs)"
            if re.search(r"/releases(/|$)", endpoint) and write:
                return "release write through the GitHub API"
            for t in toks[1:]:
                m = re.search(r"/actions/workflows/([^/]+)/dispatches", t)
                if m and PROD_WORKFLOW.search(m.group(1)):
                    return "owner-dispatched release workflow (dispatch of %s)" % m.group(1)
                if m and not re.search(r"[A-Za-z]", m.group(1)):
                    return "workflow dispatch by numeric id (the guard cannot tell whether it names a release workflow)"
            if re.search(r"/actions/(runs|jobs)/[^/]+/rerun", endpoint) and write:
                return "re-run of a GitHub Actions run (a re-run of a release or deploy run deploys again)"
            # Writes that create a commit on (or rename) a branch: like a push, they are blocked when the branch
            # is the default one or not named.
            fields = gh_fields(args)
            mtd = (method or ("POST" if body else "GET")).upper()
            unknown_body = "--input" in args or any(v.startswith("@") for v in fields.values())
            if re.search(r"/contents(/|$)", endpoint) and mtd in ("PUT", "DELETE"):
                if unknown_body or default_ref(fields.get("branch")):
                    return "file write on the default branch through the GitHub contents API (no branch field " \
                        "names another branch)"
            if re.search(r"/merges$", endpoint) and write:
                if unknown_body or default_ref(fields.get("base")):
                    return "merge into the default branch through the GitHub merges API"
            if re.search(r"/merge-upstream$", endpoint) and write:
                if unknown_body or default_ref(fields.get("branch")):
                    return "merge-upstream into the default branch through the GitHub API"
            m = re.search(r"/branches/([^/]+)/rename$", endpoint)
            if m and write and default_ref(urllib.parse.unquote(m.group(1))):
                return "rename of the default branch through the GitHub API"
        return None

    def xcrun(self, args, ctx):
        toks = [a for a in args if not a.startswith("-")]
        if toks[:1] == ["altool"] and any(a in ("--upload-app", "--upload-package") for a in args):
            return "App Store Connect upload (altool)"
        if toks[:1] == ["iTMSTransporter"] and "upload" in args:
            return "App Store Connect upload (iTMSTransporter)"
        return None

    def altool(self, args, ctx):
        if any(a in ("--upload-app", "--upload-package") for a in args):
            return "App Store Connect upload (altool)"
        return None

    def fastlane(self, args, ctx):
        toks = [a for a in args if not a.startswith("-") and ":" not in a]
        if toks[:1] in (["ios"], ["android"], ["mac"]):
            toks = toks[1:]
        if toks[:1] == ["run"]:
            toks = toks[1:]
        if toks and toks[0] in FASTLANE_UPLOADS:
            return "store upload (fastlane %s)" % toks[0]
        return None


SUPABASE_REMOTE_WRITES = {
    "postgres-config": {"update", "delete"}, "network-restrictions": {"update"}, "network-bans": {"remove"},
    "ssl-enforcement": {"update"}, "backups": {"restore"}, "branches": {"create", "update", "delete", "pause", "unpause"},
    "domains": {"create", "activate", "delete", "reverify"}, "vanity-subdomains": {"activate", "delete"},
    "sso": {"add", "remove", "update"}, "encryption": {"update-root-key"}, "projects": {"create", "delete"},
    "orgs": {"create"}}
VERCEL_WRITES = {
    "env": {"add", "rm", "remove", "update"}, "domains": {"add", "rm", "remove", "move", "buy", "transfer-in"},
    "dns": {"add", "rm", "remove", "import"}, "certs": {"add", "issue", "rm", "remove"},
    "project": {"add", "rm", "remove"}, "projects": {"add", "rm", "remove"}, "secrets": {"add", "rm", "remove", "rename"},
    "alias": {"set", "rm", "remove"}, "blob": {"put", "del", "copy", "cp"}, "git": {"connect", "disconnect"},
    "integration": {"remove"}, "rolling-release": {"start", "approve", "complete", "abort"}}
WGET_VALUE = {"postdata", "postfile", "bodydata", "bodyfile", "method", "header", "config", "execute", "inputfile",
              "output", "outputdocument", "user", "password", "httpuser", "httppassword", "referer", "useragent",
              "directoryprefix", "base", "loadcookies", "savecookies", "tries", "timeout", "wait", "level"}
URLISH = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://|[A-Za-z0-9{}\[\],*.:@-]+\.[A-Za-z{}\[\],*-]{2,}([/:?#]|$))")
GUARDED_HOSTS = {
    "api.supabase.com": "Supabase Management API",
    "api.vercel.com": "Vercel API",
    "api.appstoreconnect.apple.com": "App Store Connect API",
    "api.cloudflare.com": "Cloudflare API",
}
PROD_WORKFLOW = re.compile(r"(deploy|release|testflight|production|app-?store|submit|publish)", re.I)
FASTLANE_UPLOADS = {"pilot", "deliver", "supply", "upload_to_testflight", "upload_to_app_store",
                    "upload_to_play_store", "beta", "release", "deploy", "testflight"}
NODE_SCRIPTS = ("deploy-edge-fn.mjs", "deploy-changed-edge-fns.mjs", "deploy-edge-fn-mgmt.mjs", "manage.mjs",
                "workflow.mjs", "submit.mjs")
SCRIPT_RUNNERS = {"node", "deno", "bun", "tsx", "ts-node", "zx", "vite-node"}
RULES = {
    "git": Guard.git,
    "git-push": lambda g, a, ctx: g.git(["push"] + a, ctx),
    "git-send-pack": lambda g, a, ctx: g.git(["send-pack"] + a, ctx),
    "supabase": Guard.supabase,
    "vercel": Guard.vercel,
    "vc": Guard.vercel,  # the vercel package installs both names
    "wrangler": Guard.wrangler,
    "wrangler2": Guard.wrangler,  # the wrangler package installs wrangler, wrangler2 and cf-wrangler
    "cf-wrangler": Guard.wrangler,
    "gh": Guard.gh,
    "xcrun": Guard.xcrun,
    "altool": Guard.altool,
    "fastlane": Guard.fastlane,
    "curl": lambda g, a, ctx: g.http("curl", a, ctx),
    "wget": lambda g, a, ctx: g.http("wget", a, ctx),
    "http": lambda g, a, ctx: g.http("http", a, ctx),
    "https": lambda g, a, ctx: g.http("http", a, ctx),
    "xh": lambda g, a, ctx: g.http("http", a, ctx),
    "xhs": lambda g, a, ctx: g.http("http", a, ctx),
    "curlie": lambda g, a, ctx: g.http("curl", a, ctx) or g.http("http", a, ctx),  # curl options, httpie syntax
}

# Program names that the pattern and wrapper rules look for (see check_program).
GLOB_NAMES = set(RULES) | SHELLS | SCRIPT_RUNNERS | {
    "eval", "source", ".", "trap", "mapfile", "readarray", "ssh", "sudo", "doas", "env", "npx", "bunx", "pnpx",
    "pnpm", "yarn", "bun", "npm", "xargs", "parallel", "find", "command", "builtin", "exec", "nohup", "nice",
    "timeout", "at", "batch", "crontab", "script", "flock", "su", "runuser", "watch", "stdbuf", "caffeinate"}
WRAPPED = GLOB_NAMES - {"find"}


# ---- mention masking ------------------------------------------------------------------------
# A command line made only of programs that never run their arguments (grep, echo, git commit,
# gh pr create, ...) may quote a blocked phrase without running it. For such a line, and only
# when the line uses plain syntax (see plain_syntax) and parses cleanly, the text checks run on a
# copy in which those arguments, the literal heredoc bodies fed to them and comments are blanked.
# Program words, assignments, redirections and the arguments of every other command stay visible
# to the text checks.
#
# The line must also give the quoted text no way to run: no wrapper (xargs turns input into
# arguments), no assignment that changes what a program runs (GIT_CONFIG_PARAMETERS,
# GIT_EXTERNAL_DIFF, RIPGREP_CONFIG_PATH), no git or gh subcommand that can define or run an
# alias (git config, gh alias, git -c), no option that runs a program (rg --pre, sort
# --compress-program, git grep -O) or writes a file (sort -o, uniq INPUT OUTPUT, git log
# --output), no printf -v and no test -v (it evaluates array subscripts as code).
SAFE_PROGRAMS = {"grep", "egrep", "fgrep", "rg", "echo", "printf", "cat", "head", "tail", "wc", "ls", "jq",
                 "git", "gh", "cd", "pushd", "popd", "pwd", "true", "false", "test", "[", "sort", "uniq",
                 "cut", "tr", "basename", "dirname"}
MASK_ALL_ARGS = {"grep", "egrep", "fgrep", "rg", "echo", "printf", "cat", "head", "tail", "wc", "ls", "jq"}
GIT_MASK = {"commit", "log", "show", "shortlog", "diff", "grep", "status", "blame"}
GIT_INERT = GIT_MASK | {"rev-parse", "rev-list", "ls-files", "ls-tree", "merge-base", "describe", "branch"}
GIT_GLOBAL_VALUE = {"-C", "--git-dir", "--work-tree", "--namespace"}
GIT_GLOBAL_FLAG = {"-p", "--paginate", "-P", "--no-pager", "--bare", "--no-replace-objects", "--literal-pathspecs",
                   "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks", "--no-advice"}
GH_MASK = {("pr", "create"), ("pr", "edit"), ("pr", "comment"), ("pr", "review"), ("pr", "view"),
           ("issue", "create"), ("issue", "edit"), ("issue", "comment"), ("issue", "view")}
GH_INERT = GH_MASK | {("pr", "list"), ("pr", "status"), ("pr", "checks"), ("pr", "diff"), ("issue", "list"),
                      ("issue", "status"), ("run", "list"), ("run", "view"), ("repo", "view"),
                      ("release", "list"), ("release", "view"), ("workflow", "list"), ("workflow", "view")}
# gh api REST calls that create or edit a pull request, an issue, a comment or a review (the only way to do so
# where GitHub GraphQL is refused): only the values of their title, body and event fields are masked.
GH_PLACEHOLDER = re.compile(r"\{(?!owner\}|repo\})[^}]*\}")
GH_API_TEXT = re.compile(r"^/?repos/([A-Za-z0-9_.-]+|\{owner\})/([A-Za-z0-9_.-]+|\{repo\})/(pulls|issues|pulls/[0-9]+|issues/[0-9]+|"
                         r"pulls/[0-9]+/(reviews|comments)|issues/[0-9]+/comments|issues/comments/[0-9]+|"
                         r"pulls/comments/[0-9]+|pulls/[0-9]+/ccr/(review_threads|auto_merge|ready_for_review|"
                         r"convert_to_draft|comments/[0-9]+/(resolve|unresolve)))/?$")
GH_API_MASK_KEYS = {"title", "body", "event"}
GH_API_VALUE = {"-H", "--header", "-q", "--jq", "-t", "--template", "--cache", "-p", "--preview", "--hostname", "-X",
                "--method"}
GH_API_FLAG = {"--paginate", "--slurp", "-i", "--include", "--silent", "--verbose"}
SAFE_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr"}
SAFE_ASSIGN = {"LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LANG", "LANGUAGE", "TZ", "NO_COLOR", "CLICOLOR", "COLUMNS",
               "LINES", "TERM"}
PAGERS = {"PAGER", "GIT_PAGER", "GH_PAGER"}
CODE_MARKERS = ("`", "$((", "$[", "${", "<(", ">(")
PLAIN = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:=@%+,~^*?[]-")
PLAIN_HEREDOC = re.compile(r"<<[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\")(?=[ \t\n;&|]|$)")
PLAIN_REDIR = re.compile(r"(?:[0-9]?>>?|&>>?)[ \t]*(?:/dev/null|/dev/stdout|/dev/stderr)(?=[ \t\n;&|]|$)|"
                         r"[0-9]?>&[0-9](?=[ \t\n;&|]|$)")
COMMENT_META = set(";&|<>()$`\\\"'")
NON_ASCII_BACKSLASH = re.compile(r"[^\x00-\x7f]\\")
CAT_SUB = re.compile(r"\$\(cat <<(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\")\n")


def literal_body_end(text, i, delim):
    """i starts the body of a heredoc with a quoted plain delimiter: the index just past its delimiter line,
    or -1 when there is none or a body line starts with the delimiter (bash 5.2 can end a body inside $(...)
    at a line such as `EOF)`)."""
    n = len(text)
    while True:
        e = text.find("\n", i)
        line = text[i:] if e < 0 else text[i:e]
        if line == delim:
            return n if e < 0 else e + 1
        if e < 0 or line.lstrip(" \t").startswith(delim):
            return -1
        i = e + 1


def early_close(text, j, stop, comments):
    """True when a parser that does not know heredocs (bash 3.2, the macOS /bin/bash, finds the end of $(...)
    this way, honouring quotes and, outside double quotes, comments) would close the substitution that starts
    at j before stop. Running off the end is a syntax error there, which runs nothing."""
    level, k = 1, j
    while k < stop:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch in "'`":
            e = text.find(ch, k + 1, stop)
            if e < 0:
                return False
            k = e + 1
            continue
        if ch == '"':
            k += 1
            while k < stop and text[k] != '"':
                k += 2 if text[k] == "\\" else 1
            if k >= stop:
                return False
            k += 1
            continue
        if ch == "#" and comments and (k == j or text[k - 1] in " \t\n"):
            e = text.find("\n", k, stop)
            if e < 0:
                return False
            k = e
            continue
        if ch == "(":
            level += 1
        elif ch == ")":
            level -= 1
            if level == 0:
                return True
        k += 1
    return False


def plain_word(text, i):
    """The index just past the plain word that starts at i, or -1 (see plain_syntax)."""
    n, start = len(text), i
    while i < n and text[i] not in " \t\n;&|":
        c = text[i]
        if c in PLAIN or (c == "#" and i > start):
            i += 1
        elif c == "'":
            e = text.find("'", i + 1)
            if e < 0:
                return -1
            i = e + 1
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                ch = text[i]
                if ch == "\\":
                    if text[i + 1:i + 2] not in ('"', "\\"):
                        return -1
                    i += 2
                elif ch == "`":
                    return -1
                elif ch == "$":
                    m = CAT_SUB.match(text, i)
                    if not m:
                        return -1
                    j = literal_body_end(text, m.end(), m.group(1) or m.group(2))
                    if j < 0 or text[j:j + 1] != ")" or early_close(text, i + 2, j, False) or \
                            early_close(text, i + 2, j, True):
                        return -1
                    i = j + 1
                else:
                    i += 1
            if i >= n:
                return -1
            i += 1
        else:
            return -1
    return i if i > start else -1


def plain_syntax(text):
    """True when the text uses only plain shell syntax, which bash, zsh and the scanner read alike: words of
    letters, digits and _./:=@%+,~^*?[]- (and # inside a word), single quotes, double quotes holding no $, `
    or backslash other than \\" and \\\\, the separators ; && || | and newline, comments, redirections to
    /dev/null, /dev/stdout or /dev/stderr, fd duplications such as 2>&1, input from a plain file,
    here-strings, heredocs whose delimiter is a plain word in single or double quotes and whose body has no
    line starting with it, and the $(cat <<'EOF' ... EOF) substitution inside double quotes. Masking applies
    to nothing else: no $ expansion, backtick, backslash outside quotes, parenthesis, brace, ! or & alone."""
    n, i, pending = len(text), 0, []
    while i < n:
        c = text[i]
        if c in " \t":
            i += 1
        elif c == "\n":
            i += 1
            for d in pending:
                i = literal_body_end(text, i, d)
                if i < 0:
                    return False
            pending = []
        elif c == "#":
            e = text.find("\n", i)
            e = n if e < 0 else e
            if any(ch in COMMENT_META for ch in text[i:e]):
                return False  # a shell that reads # literally (interactive zsh) would run what follows
            i = e
        elif c in ";|":
            if text[i:i + 2] in (";;", ";&", "|&"):
                return False
            i += 2 if text[i:i + 2] == "||" else 1
        elif c == "&":
            m = PLAIN_REDIR.match(text, i)
            if text[i:i + 2] == "&&":
                i += 2
            elif m:
                i = m.end()
            else:
                return False
        elif c == "<":
            m = PLAIN_HEREDOC.match(text, i)
            if m:
                pending.append(m.group(1) or m.group(2))
                i = m.end()
            elif text.startswith("<<<", i):
                i += 3
            elif text[i + 1:i + 2] in ("<", "&", ">", "("):
                return False
            else:
                i += 1
        elif c in ">0123456789" and PLAIN_REDIR.match(text, i):
            i = PLAIN_REDIR.match(text, i).end()
        elif c == ">":
            return False
        else:
            i = plain_word(text, i)
            if i < 0:
                return False
    return not pending


def git_subcommand(args):
    """Index in args (the words after `git`) of the subcommand, or None when an option before it
    could change what git runs (-c, --config-env, --exec-path) or is not a known global option."""
    j = 0
    while j < len(args) and args[j].startswith("-"):
        o = args[j]
        name = o.split("=", 1)[0]
        if name in GIT_GLOBAL_VALUE:
            j += 1 if "=" in o else 2
        elif o in GIT_GLOBAL_FLAG:
            j += 1
        else:
            return None
    return j if j < len(args) else None


def git_inert(args):
    j = git_subcommand(args)
    if j is None or args[j] not in GIT_INERT:
        return False
    for a in args[j + 1:]:
        if a.startswith("--ou"):  # --output=<file> writes a file
            return False
        if args[j] == "grep" and (a.startswith("--op") or (a.startswith("-") and not a.startswith("--") and "O" in a)):
            return False  # git grep -O<cmd> / --open-files-in-pager runs a program
    return True


def gh_api_parse(args):
    """For gh api ARGS (args[0] == "api"): (endpoint, method, fields), where fields lists (word index, prefix the word
    starts with before the key, key, value, -F) for each -f/-F/--field/--raw-field; None for any other option
    (--input among them) or more than one endpoint."""
    endpoint, method, fields, k = None, None, [], 1
    while k < len(args):
        a = args[k]
        if a in ("-f", "-F", "--field", "--raw-field") and k + 1 < len(args):
            key, eq, value = args[k + 1].partition("=")
            if not eq:
                return None
            fields.append((k + 1, "", key, value, a in ("-F", "--field")))
            k += 2
            continue
        m = re.match(r"^(--field=|--raw-field=|-[fF])(.*)$", a)
        if m:
            key, eq, value = m.group(2).partition("=")
            if not eq:
                return None
            fields.append((k, m.group(1), key, value, m.group(1) in ("-F", "--field=")))
            k += 1
            continue
        if a in GH_API_VALUE and k + 1 < len(args):
            if a in ("-X", "--method"):
                method = args[k + 1].upper()
            k += 2
            continue
        if a.startswith(("--method=", "--jq=", "--template=", "--header=", "--cache=", "--hostname=", "--preview=")):
            if a.startswith("--method="):
                method = a.split("=", 1)[1].upper()
            k += 1
            continue
        if a.startswith("-X") and len(a) > 2:
            method = a[2:].upper()
            k += 1
            continue
        if a in GH_API_FLAG:
            k += 1
            continue
        if a.startswith("-") or endpoint is not None:
            return None
        endpoint = a
        k += 1
    if endpoint is None:
        return None
    return re.split(r"[?#]", endpoint, 1)[0], method, fields


def gh_api_inert(args):
    """A read (no fields, GET) of any endpoint, or a write to an endpoint in GH_API_TEXT."""
    parsed = gh_api_parse(args)
    if parsed is None:
        return False
    endpoint, method, fields = parsed
    if not fields and method in (None, "GET", "HEAD"):
        return True
    return bool(GH_API_TEXT.match(endpoint))


def inert_command(cmd):
    """True when this simple command cannot run or write anything its words or input say."""
    for op, target in cmd["redirs"]:
        if ">" in op and target not in SAFE_TARGETS:
            return False
    w, changed = list(cmd["words"]), True
    while w and changed:
        changed = False
        while w and (w[0] in KEYWORDS or w[0] == "time"):
            if w.pop(0) == "time" and w and w[0] == "-p":
                w.pop(0)
            changed = True
        while w and ASSIGN.match(w[0]):
            name, _, value = w.pop(0).partition("=")
            if not (name in SAFE_ASSIGN or (name in PAGERS and value in ("", "cat"))):
                return False
            changed = True
    if not w:
        return True
    prog, args = w[0], w[1:]
    if prog not in SAFE_PROGRAMS:
        return False  # also refuses a path (./grep) and every wrapper (xargs, env, sudo, npx, ...)
    if prog == "git":
        return git_inert(args)
    if prog == "gh":
        if args[:1] == ["api"]:
            return gh_api_inert(args)
        return len(args) > 1 and (args[0], args[1]) in GH_INERT
    if prog == "rg":
        return not any(a.startswith(("--pre", "--hostname-bin")) for a in args)
    if prog == "sort":
        return not any(a.startswith(("--o", "--co")) or (a[:1] == "-" and a[1:2] != "-" and "o" in a) for a in args)
    if prog == "uniq":
        return sum(1 for a in args if a == "-" or not a.startswith("-")) <= 1
    if prog == "printf":
        return not (args and args[0].startswith("-v"))
    if prog in ("test", "["):
        return not any(a.startswith(("-v", "-R")) for a in args)
    return True


SIBLING_GIT = {"add", "push", "checkout", "switch", "fetch", "stash", "pull", "restore", "reset", "rm", "mv", "tag"}
SIBLING_NPM = {"test", "t", "ci", "install", "i", "run", "run-script"}
SIBLING_DENO = {"test", "fmt", "lint", "check", "task"}


def sibling_command(cmd, text):
    """True for a command that may stand beside masked mentions because it cannot read them: it is not in a
    pipeline, has no assignment, heredoc, here-string or file redirection, every word is plain text (no quote,
    expansion or escape, so it holds none of the masked text), and it is a common step of the commit-and-PR flow
    (git add/push/checkout/switch/fetch/stash/pull, npm/pnpm/yarn test/ci/install/run, deno test, cd, mkdir).
    Its own words stay visible to the text checks, and the shell-aware check judges it in full."""
    if cmd["sep"] == "|" or cmd["end"] == "|" or cmd["heredocs"] or cmd["herestrings"]:
        return False
    if any(">" in op and t not in SAFE_TARGETS or "<" in op for op, t in cmd["redirs"]):
        return False
    w = cmd["words"]
    if not w or len(cmd["spans"]) != len(w) or any(ASSIGN.match(x) for x in w[:1]):
        return False
    if not all(all(ch in PLAIN for ch in text[a:b]) for a, b in cmd["spans"]):
        return False
    prog, args = w[0], w[1:]
    if prog == "git":
        j = git_subcommand(args)
        return j is not None and args[j] in SIBLING_GIT
    if prog in ("npm", "pnpm", "yarn", "bun"):
        return bool(args) and args[0] in SIBLING_NPM
    if prog == "deno":
        return bool(args) and args[0] in SIBLING_DENO
    return prog in ("cd", "mkdir", "sleep", "true", "pwd")


def line_is_inert(text, depth=0):
    """True when every command in text, nested ones included, is inert (see inert_command) or, at the top level,
    a sibling (see sibling_command), and the text parses without anomalies."""
    if depth > MAX_DEPTH:
        return False
    commands, nested, info = scan(text)
    if info["anomalies"] or not all(inert_command(c) or (depth == 0 and sibling_command(c, text)) for c in commands):
        return False
    return all(line_is_inert(inner, depth + 1) for inner, _owner in nested)


def quoted_text_is_data(text):
    """True when quoted text in this line can only be data: the line is plain syntax and made of inert and
    sibling commands, none of which evaluates a word again (no eval, source, test -v, let, declare, read, shell,
    ${x@P} or $_). Then a backtick or $( inside single quotes is not checked as code."""
    try:
        return not NON_ASCII_BACKSLASH.search(text) and plain_syntax(text) and line_is_inert(text)
    except Exception:
        return False


def mask_from(words):
    """Index of the first word that may be blanked in this command, or None."""
    k = 0
    while k < len(words) and ASSIGN.match(words[k]):
        k += 1
    if k >= len(words):
        return None
    prog, rest = words[k], words[k + 1:]
    if prog in MASK_ALL_ARGS:
        if prog == "rg" and any(a.startswith("--pre") for a in rest):
            return None
        return k + 1
    if prog == "git":
        j = git_subcommand(rest)
        if j is None or rest[j] not in GIT_MASK or not git_inert(rest):
            return None
        return k + 2 + j
    if prog == "gh" and len(rest) > 1 and (rest[0], rest[1]) in GH_MASK:
        return k + 3
    return None


def gh_api_mask_spans(text, cmd):
    """The spans of the title, body and event values of a gh api write to an endpoint in GH_API_TEXT that can only
    be data (a -F value that reads a file, @path, stays visible)."""
    w = cmd["words"]
    if len(w) < 2 or w[0] != "gh" or w[1] != "api" or len(cmd["spans"]) != len(w):
        return []
    parsed = gh_api_parse(w[1:])
    if parsed is None or not GH_API_TEXT.match(parsed[0]):
        return []
    out = []
    for k, prefix, key, value, typed in parsed[2]:
        if key not in GH_API_MASK_KEYS or (typed and value.startswith("@")):
            continue
        a, b = cmd["spans"][k + 1]
        if not word_is_data(text, a, b, cmd["flags"][k + 1]):
            continue
        raw = text[a:b]
        for i, ch in enumerate(raw):
            if ch != "=":
                continue
            seen = raw[:i].replace('"', "").replace("'", "")
            if seen == prefix + key:
                out.append((a + i + 1, b))
                break
            if len(seen) >= len(prefix + key):
                break
    return out


def expands(body):
    return any(m in body for m in ("$(", "${", "$[", "`"))


def word_is_data(text, a, b, word_flags):
    """True when the word text[a:b] can only be data: it holds no expansion that runs code, except
    $(cat <<'EOF' ... EOF) substitutions whose body is literal."""
    risky, subs = word_flags
    if risky:
        return False
    cut = []  # literal heredoc bodies inside the word, left out of the marker checks below
    for s, e in subs:
        cmds, deeper, inf = scan(text[s:e])
        if deeper or inf["anomalies"] or len(cmds) != 1:
            return False
        c = cmds[0]
        if c["words"] != ["cat"] or len(c["heredocs"]) != 1 or c["redirs"] or c["herestrings"]:
            return False
        if not c["heredoc_literal"][0] and expands(c["heredocs"][0]):
            return False
        hs, he = c["heredoc_spans"][0]
        cut.append((s + hs, s + he))
    raw = "".join(text[k] for k in range(a, b) if not any(x <= k < y for x, y in cut))
    raw = outside_single_quotes(raw)  # a ` or $( inside single quotes is literal (plain_syntax holds)
    if any(m in raw for m in CODE_MARKERS):
        return False
    return raw.count("$(") == len(subs)


def outside_single_quotes(word):
    """The word with its single-quoted parts removed (quotes inside double quotes are kept as text)."""
    out, k, n, dq = [], 0, len(word), False
    while k < n:
        ch = word[k]
        if dq:
            if ch == "\\" and k + 1 < n:
                out.append(word[k:k + 2])
                k += 2
                continue
            dq = ch != '"'
            out.append(ch)
        elif ch == "'":
            e = word.find("'", k + 1)
            k = n if e < 0 else e + 1
            continue
        else:
            dq = ch == '"'
            out.append(ch)
        k += 1
    return "".join(out)


def mask_mentions(text):
    """The text with inert spans blanked, or None when masking does not apply."""
    # In a multibyte locale such as Shift_JIS, GBK or Big5 (set by LC_ALL=... on an earlier line, or already
    # set), the last byte of a UTF-8 character can start a two-byte character that swallows the next byte. A
    # swallowed backslash turns \" inside double quotes into the closing quote, so bash then runs text that
    # masking took for a quoted argument. Lines with a non-ASCII character right before a backslash stay
    # unmasked.
    if NON_ASCII_BACKSLASH.search(text):
        return None
    if not plain_syntax(text) or not line_is_inert(text):
        return None
    commands, _nested, info = scan(text)
    chars = list(text)

    def blank(a, b):
        for k in range(max(a, 0), min(b, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "

    for a, b in info["comments"]:
        blank(a, b)
    for cmd in commands:
        for a, b in gh_api_mask_spans(text, cmd):
            blank(a, b)
        m = mask_from(cmd["words"])
        if m is None:
            continue
        for (a, b), word_flags in zip(cmd["spans"][m:], cmd["flags"][m:]):
            if word_is_data(text, a, b, word_flags):
                blank(a, b)
        for (a, b), literal in zip(cmd["heredoc_spans"], cmd["heredoc_literal"]):
            if literal:
                blank(a, b)
    return "".join(chars).replace("\0", " ")


def close_heredoc_unaware(text, j, comments):
    """Index of the parenthesis that closes the $( whose body starts at j for a parser that does not know
    heredocs (bash 3.2, the macOS /bin/bash), or -1. Like early_close, but it scans to the end."""
    level, k, n = 1, j, len(text)
    while k < n:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch in "'`":
            e = text.find(ch, k + 1)
            if e < 0:
                return -1
            k = e + 1
            continue
        if ch == '"':
            k += 1
            while k < n and text[k] != '"':
                k += 2 if text[k] == "\\" else 1
            if k >= n:
                return -1
            k += 1
            continue
        if ch == "#" and comments and (k == j or text[k - 1] in " \t\n"):
            e = text.find("\n", k)
            if e < 0:
                return -1
            k = e
            continue
        if ch == "(":
            level += 1
        elif ch == ")":
            level -= 1
            if level == 0:
                return k
        k += 1
    return -1


HEREDOC_OP = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def alternate_readings(text):
    """Other ways a shell may read the command, which the shell-aware check also checks: in a Shift_JIS, GBK or
    Big5 locale a backslash after a non-ASCII character is swallowed; an interactive zsh without
    interactive_comments reads # literally; and bash 3.2 ends a $( at the first unmatched ) even inside a
    heredoc body, which the second reading models by ending the heredoc there."""
    out = []
    if NON_ASCII_BACKSLASH.search(text):
        out.append((NON_ASCII_BACKSLASH.sub(lambda m: m.group(0)[0] + "x", text), False))
    if "#" in text:
        out.append((text, True))  # Guard(literal_hash=True) reads # literally at every nesting level
    for count, m in enumerate(re.finditer(r"\$\(", text)):
        if count >= 16:
            break
        j = m.end()
        for comm in (False, True):
            k = close_heredoc_unaware(text, j, comm)
            if k < 0:
                continue
            for h in HEREDOC_OP.finditer(text, j, k):
                nl = text.find("\n", h.end(), k)
                if nl < 0:
                    continue
                delim = h.group(2)
                body = text[nl + 1:k].split("\n")
                if any(line.lstrip("\t") == delim for line in body):
                    continue  # the heredoc ends before the parenthesis: both parsers agree
                out.append((text[:k] + "\n" + delim + "\n" + text[k:], False))
                break
    return list(dict.fromkeys(x for x in out if x != (text, False)))[:8]


def hash_literal(text):
    """The text as a shell that reads # literally sees it: a # that starts a command becomes a program that does
    nothing with its arguments (zsh cannot find '#'), a # after other words an ordinary argument."""
    try:
        comments = scan(text)[2]["comments"]
    except Exception:
        return text
    chars = list(text)
    for a, _b in comments:
        if chars[a] == "#":
            before = text[:a].rstrip(" \t")
            chars[a] = "true " if not before or before[-1] in "\n;&|({" else "x"
    return "".join(chars)


def main():
    raw = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
    try:
        data = json.loads(raw)
    except Exception:
        print("ERR")
        return
    ti = data.get("tool_input") if isinstance(data, dict) else None
    cmd = ti.get("command") if isinstance(ti, dict) else None
    if not isinstance(cmd, str):
        print("ERR")
        return
    try:
        g = Guard(data.get("cwd") or "")
        g.quoted_data = quoted_text_is_data(cmd)
        reason = g.check_script(cmd)
        # The other readings are checked at every length (they do not depend on the masking limit). Past
        # MAX_SCRIPT_BYTES a command that has one is blocked instead: checking each reading would outlast the
        # hook timeout.
        alts = alternate_readings(cmd) if not reason else []
        if alts and len(cmd) > MAX_SCRIPT_BYTES:
            reason = UNCHECKED + "the command is larger than %d KiB and holds text that some shells read " \
                "differently (a backslash after a non-ASCII character, a # comment, or a heredoc inside $(...)), " \
                "too large to check every reading" % (MAX_SCRIPT_BYTES // 1024)
            alts = []
        if not reason:
            for alt, literal_hash in alts:
                g = Guard(data.get("cwd") or "")
                g.literal_hash = literal_hash
                g.quoted_data = quoted_text_is_data(hash_literal(alt) if literal_hash else alt)
                reason = g.check_script(alt)
                if reason:
                    break
    except Exception as e:  # RecursionError and anything else: the text checks alone would miss what this layer sees
        reason = "the shell-aware check failed on this command (%s)" % type(e).__name__
    out = "BLOCK:" + reason if reason else "OK"
    if not reason and len(cmd.encode("utf-8", "surrogateescape")) <= MAX_MASK_BYTES:
        try:
            masked = mask_mentions(cmd)
        except Exception:
            masked = None
        if masked is not None and masked != cmd:
            out = "MASK:" + masked
    sys.stdout.buffer.write(out.encode("utf-8", "replace"))


try:
    main()
except Exception:
    print("ERR")
NP_GUARD_PY_END

# 1. Shell-aware check. MASK: is the command with the quoted text of an inert line blanked.
masked=""
if command -v python3 >/dev/null 2>&1; then
  # The program is passed in 64 KiB pieces: Linux refuses a single argument over 128 KiB (MAX_ARG_STRLEN), and
  # python3 would then not run at all. The program is ASCII, so the pieces join back byte for byte.
  verdict="$(printf '%s' "$input" | python3 -I -c 'import sys; exec(compile("".join(sys.argv[1:]), "np-guard", "exec"))' \
    "${NP_GUARD_PY:0:65536}" "${NP_GUARD_PY:65536:65536}" "${NP_GUARD_PY:131072:65536}" "${NP_GUARD_PY:196608}" \
    2>/dev/null)" || verdict=""
  case "$verdict" in
    BLOCK:CANNOT_CHECK:*) block_unchecked "${verdict#BLOCK:CANNOT_CHECK:}" ;;
    BLOCK:*) block "${verdict#BLOCK:}" ;;
    MASK:*) masked="${verdict#MASK:}" ;;
  esac
fi

# 2. Text checks. They always run, on the masked copy when there is one, else on the command.
cmd="${masked:-}"
if [ -z "$cmd" ] && command -v jq >/dev/null 2>&1; then
  cmd="$(printf '%s' "$input" | jq -r '.tool_input.command // empty' 2>/dev/null || true)"
fi
# Last resort: match against the raw JSON. The patterns below accept a closing quote as a word end.
if [ -z "$cmd" ]; then cmd="$input"; fi
has() { printf '%s' "$cmd" | grep -Eq -e "$1"; }
hasi() { printf '%s' "$cmd" | grep -Eiq -e "$1"; }

# The Vercel CLI under either of its names (the vercel package installs vercel and vc).
V='(vercel|(^|[^[:alnum:]_.-])vc)'
# End of a word: whitespace, a shell separator, a quote, or the end of the text.
E='([[:space:];&|)"'"'"'`\\]|$)'

if has "supabase[^;&|]* +(functions +(deploy|delete)|secrets +(set|unset)|db +push|migrations? +(up|repair)|config +push)$E"; then block "Supabase production change (deploy, secret, migration or config)"; fi
if has "supabase[^;&|]* +db +reset[^;&|]*--(linked|db-url)"; then block "remote database reset"; fi
if has "supabase[^;&|]* +(postgres-config +(update|delete)|network-restrictions +update|network-bans +remove|ssl-enforcement +update|backups +restore|branches +(create|update|delete|pause|unpause)|vanity-subdomains +(activate|delete)|sso +(add|remove|update)|encryption +update-root-key|notebooks +push|bootstrap)$E"; then block "Supabase project change"; fi
if has "supabase[^;&|]* +(db +query|test +db|migrations? +(squash|down)|seed +buckets|storage +(rm|mv|cp))[^;&|]*--(linked|db-url)"; then block "Supabase change on the linked or remote project"; fi
if has "$V(@[^[:space:]]+)?( +[^ ;&|]+)* +(env +(add|rm|remove|update)|redeploy|remove|rm|domains +(add|rm|remove|move|buy))$E"; then block "Vercel project change (env, redeploy, remove or domains)"; fi
if has "wrangler2? +pages +(deploy|publish)[^;&|]*--branch[= ]+(main|master|production)$E"; then block "Cloudflare Pages production deploy"; fi
if has "wrangler2? +((versions|deployments) +)?(delete|rollback)$E"; then block "Cloudflare Worker delete or rollback"; fi

case "$cmd" in
  *"fn:deploy"*|*"env:set"*)                     block "manage.mjs fn:deploy or env:set" ;;
  *"deploy-edge-fn.mjs"*|*"deploy-changed-edge-fns.mjs"*) block "Edge Function deploy" ;;
  *"vercel promote"*|*"vercel rollback"*|*"vc promote"*|*"vc rollback"*|*"--target production"*|*"--target=production"*) block "Vercel production change" ;;
  *"submit.mjs"*|*"--upload-app"*|*"--upload-package"*) block "App Store upload or submission" ;;
esac

# Deploy tools whose --dry-run form is a safe preview.
if has "deploy-edge-fn-mgmt\.mjs" && ! has "--dry-run$E"; then block "Edge Function deploy (deploy-edge-fn-mgmt.mjs without --dry-run)"; fi
if has "$V(@[^[:space:]]+)?( +[^ ;&|]+)* +--prod(uction)?$E"; then block "Vercel production deploy"; fi
if has "wrangler2? +(versions +)?(deploy|publish)$E" && ! has "--dry-run$E"; then block "Cloudflare Worker deploy"; fi
if has "wrangler2? +(versions +)?secret +(put|bulk|delete)$E"; then block "Cloudflare secret write"; fi
if has "workflow\.mjs +(deploy|promote)$E"; then block "workflow.mjs deploy/promote"; fi
if has "fastlane +((ios|android|mac) +)?(pilot|deliver|supply|beta|release|deploy|testflight|upload_to_[a-z_]+)$E"; then block "store upload (fastlane)"; fi
if has "gh +workflow +run +[^ ]*(deploy|release|testflight|production|app-?store|submit|publish)"; then block "owner-dispatched release workflow"; fi

# HTTP writes to production control-plane APIs.
# Host and method in any letter case (curl and wget accept HTTPS://API.SUPABASE.COM:443); a short data option may
# carry its value directly (-d'[]', -sSd@f).
if hasi "api\.(supabase\.com|vercel\.com|appstoreconnect\.apple\.com|cloudflare\.com)" && \
   hasi "(-X *|--request[= ]+|--method[= ]+)['\"]?(POST|PUT|PATCH|DELETE)|[[:space:]](-[a-zA-Z]*[dFT]|--data[a-z-]*|--form[a-z-]*|--json|--upload-file|--post-data|--post-file|--body-data|--body-file)"; then
  block "HTTP write to a production control-plane API"
fi

# Force pushes, in any argument position (a leading + on a refspec is a force push too).
if has "git +push" && has "git +push([[:space:]]+[^[:space:];&|]+)*[[:space:]]+(--force(-with-lease)?(=[^[:space:]]*)?|-[a-zA-Z]*f[a-zA-Z]*|\+[^[:space:];&|]+)$E"; then block "force push"; fi

# Direct pushes to a default branch, with or without git -C/-c options (rulesets block them server-side too).
G='git( +-[Cc] +[^ ]+)* +push'
if has "$G( +[^ ;&|]+)* +(refs/heads/)?(main|master)$E"; then block "push to the default branch"; fi
if has "$G( +[^ ;&|]+)* +[^ ;&|]*:(refs/heads/)?(main|master)$E"; then block "push to the default branch"; fi
if has "$G( +[^ ]+)* +--(all|mirror|branches)$E"; then block "push of every branch"; fi
# A bare `git push` (or `git push origin`) while main is checked out.
if has "(^|[;&|][[:space:]]*|\"command\": *\")git push( +-u)?( +origin)? *($|[;&|\"])"; then
  cur="$(git symbolic-ref --short -q HEAD 2>/dev/null || true)"
  case "$cur" in main|master) block "push to the default branch (the checked-out branch is $cur)" ;; esac
fi

exit 0
