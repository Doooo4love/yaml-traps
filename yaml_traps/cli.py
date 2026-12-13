"""Scan YAML files for values that do not mean what they look like.

Line-based on purpose: no PyYAML dependency, and it works on files that
a real parser would choke on (which is rather the point).
"""

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox"}
YAML_EXT = {".yml", ".yaml"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

# YAML 1.1 boolean words. true/false are booleans in 1.2 too, so they are
# deliberately not in here.
BOOL_WORDS = {}
for _w in ("y", "Y", "yes", "Yes", "YES", "on", "On", "ON"):
    BOOL_WORDS[_w] = "true"
for _w in ("n", "N", "no", "No", "NO", "off", "Off", "OFF"):
    BOOL_WORDS[_w] = "false"

NULL_WORDS = {"~", "null", "Null", "NULL"}

LEADING_ZERO = re.compile(r"^-?0[0-9]+$")
SEXAGESIMAL = re.compile(r"^-?\d+(?::[0-5]?\d)+(?:\.\d+)?$")
TIMESTAMP = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[-+]\d{2}(?::\d{2})?)?)?$"
)
SPECIAL_FLOAT = re.compile(r"^(?:[-+]?(?:\.inf|\.Inf|\.INF)|\.nan|\.NaN|\.NAN)$")
UNDERSCORE_NUMBER = re.compile(r"^-?\d[\d_]*_\d[\d_]*(?:\.\d+)?$")
BLOCK_SCALAR = re.compile(r"^[|>][+-]?\d*$")


@dataclass
class Finding:
    path: str
    line: int
    severity: str
    rule: str
    message: str
    value: str


def _strip_comment(line):
    """Remove a trailing comment. A # only starts one outside quotes and
    at the start of the line or after whitespace, so http://x#frag and
    "hello # world" survive."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if i + 1 < len(line) and line[i + 1] == "'":
                    i += 1  # '' is an escaped quote in YAML
                else:
                    quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _is_quoted(text):
    return len(text) >= 2 and text[0] in "\"'" and text[-1] == text[0]


def _split_key(content):
    """Split 'key: value' at the first ': ' (or trailing ':') outside
    quotes and flow collections. Returns (key, value) or None.

    The colon has to be followed by a space or end-of-line, so a key like
    1:30 or a value like http://example.com does not split early.
    """
    quote = None
    depth = 0
    i = 0
    while i < len(content):
        ch = content[i]
        if quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0 and (i + 1 == len(content) or content[i + 1] in " \t"):
            return content[:i].strip(), content[i + 1:].strip()
        i += 1
    return None


def _split_flow(inner):
    """Split flow-collection contents on top-level commas."""
    parts, quote, depth, start = [], None, 0, 0
    for i, ch in enumerate(inner):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(inner[start:i].strip())
            start = i + 1
    parts.append(inner[start:].strip())
    return [p for p in parts if p]


def _quote_hint(value):
    return 'quote it if you mean the string: "%s"' % value


def _check_scalar(findings, path, lineno, value, is_key=False):
    """Run the scalar rules against one unquoted plain scalar."""
    if not value or _is_quoted(value) or value[0] in "\"'":
        return
    where = "key" if is_key else "value"

    def add(severity, rule, message):
        findings.append(Finding(path, lineno, severity, rule, message, value))

    # Indicator characters: alias/anchor/tag/reserved. A lone *word is an
    # alias reference and errors if nothing defined that anchor.
    if value[0] in "*&!%@`":
        kind = {"*": "an alias reference", "&": "an anchor", "!": "a tag"}.get(
            value[0], "a reserved indicator")
        if " " in value and value[0] in "&!":
            # &anchor actual-value / !tag actual-value: the anchor/tag is
            # probably deliberate, but the scalar after it can still trap.
            _check_scalar(findings, path, lineno, value.split(None, 1)[1].strip(), is_key)
            return
        add("medium", "anchor-alias",
            "%r starts with %r, so YAML reads it as %s, not a plain string; %s"
            % (value, value[0], kind, _quote_hint(value)))
        return

    if value in BOOL_WORDS:
        becomes = BOOL_WORDS[value]
        msg = ("%r as a %s: YAML 1.1 parsers read boolean %s, "
               "YAML 1.2 reads the string; %s"
               % (value, where, becomes, _quote_hint(value)))
        if value == "NO" and not is_key:
            msg += " (the Norway problem: NO is Norway's country code)"
        if is_key and value.lower() == "on":
            msg += " (GitHub Actions workflows hit exactly this: the key becomes true)"
        add("high", "bool-1.1", msg)
        return

    if value in NULL_WORDS:
        add("medium", "null-word",
            "%r as a %s parses as null/None, not a string; %s"
            % (value, where, _quote_hint(value)))
        return

    if LEADING_ZERO.match(value):
        digits = value.lstrip("-")
        if all(c in "01234567" for c in digits):
            octal = int(value, 8)
            msg = ("%r: YAML 1.1 reads this as octal %d, YAML 1.2 as decimal %s; "
                   "zip codes and IDs lose the leading zero; %s"
                   % (value, octal, str(int(value)), _quote_hint(value)))
        else:
            msg = ("%r: leading zero makes YAML 1.1 try octal, but %s is not "
                   "valid octal, so parsers error or disagree; %s"
                   % (value, value, _quote_hint(value)))
        add("high", "leading-zero", msg)
        return

    if SEXAGESIMAL.match(value):
        sign = -1 if value.startswith("-") else 1
        total = 0.0
        for part in value.lstrip("-").split(":"):
            total = total * 60 + float(part)
        total *= sign
        shown = int(total) if total == int(total) else total
        add("medium", "sexagesimal",
            "%r: YAML 1.1 reads this base-60, as the number %s, not a time "
            "or ratio string; %s" % (value, shown, _quote_hint(value)))
        return

    if TIMESTAMP.match(value):
        add("low", "timestamp",
            "%r: some parsers turn this into a date/datetime object, others "
            "leave a string; %s" % (value, _quote_hint(value)))
        return

    if SPECIAL_FLOAT.match(value):
        add("low", "special-float",
            "%r parses as a float infinity/NaN in YAML, not a string; %s"
            % (value, _quote_hint(value)))
        return

    if UNDERSCORE_NUMBER.match(value):
        add("low", "underscore-number",
            "%r: some parsers read the number %s, others the string; %s"
            % (value, value.replace("_", ""), _quote_hint(value)))
        return

    if not is_key and ": " in value:
        add("medium", "colon-in-value",
            "unquoted value %r contains ': ', which usually breaks parsing "
            "or truncates the string; %s" % (value, _quote_hint(value)))


def _check_value(findings, path, lineno, value):
    """Check a mapping value, descending into flow collections."""
    if not value or _is_quoted(value):
        return
    if value.startswith("[") and value.endswith("]"):
        for item in _split_flow(value[1:-1]):
            _check_value(findings, path, lineno, item)
        return
    if value.startswith("{") and value.endswith("}"):
        for item in _split_flow(value[1:-1]):
            pair = _split_key(item)
            if pair:
                _check_scalar(findings, path, lineno, pair[0], is_key=True)
                _check_value(findings, path, lineno, pair[1])
            else:
                _check_scalar(findings, path, lineno, item)
        return
    _check_scalar(findings, path, lineno, value)


def scan_text(text, path="<text>"):
    findings = []
    block_indent = None  # indent of the key that opened a | or > block
    # Stack of [indent, {keys seen}] frames for duplicate-key detection.
    frames = []

    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        # Inside a block scalar, everything more indented than the key is
        # literal text. It can say "country: NO" all day; it is a string.
        if block_indent is not None:
            if indent > block_indent or raw[:1] in " \t":
                if indent > block_indent:
                    continue
            block_indent = None

        if "yaml-ok" in raw:
            continue

        leading = raw[:len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in leading:
            findings.append(Finding(
                path, lineno, "high", "tab-indent",
                "tab used for indentation; YAML forbids it and parsers error "
                "or misread the nesting, use spaces", "\t"))
            indent = len(leading.expandtabs(2))

        line = _strip_comment(raw)
        if not line.strip() or line.strip() in ("---", "..."):
            continue
        content = line.strip()
        eff_indent = indent

        # List items: '- value', '- key: value', even '- - NO'.
        is_item = False
        while content == "-" or content.startswith("- "):
            is_item = True
            rest = content[1:].lstrip()
            eff_indent += len(content) - len(rest)
            content = rest
            if not content:
                break
        if not content:
            continue
        if is_item:
            # A new list item starts a fresh mapping, so keys from the
            # previous item at this level are not duplicates.
            frames = [f for f in frames if f[0] < eff_indent]

        if BLOCK_SCALAR.match(content) and is_item:
            block_indent = indent
            continue

        pair = _split_key(content)
        if pair is None:
            # Bare scalar. Only trust it as a value in a list item; a bare
            # indented line is usually a wrapped plain scalar.
            if is_item:
                _check_value(findings, path, lineno, content)
            continue

        key, value = pair
        if key.startswith("? "):
            key = key[2:].strip()

        # Duplicate keys at the same indent under the same parent. Later
        # ones silently win in most parsers, which is its own trap.
        frames = [f for f in frames if f[0] <= eff_indent]
        norm_key = key[1:-1] if _is_quoted(key) else key
        if frames and frames[-1][0] == eff_indent:
            if norm_key in frames[-1][1]:
                findings.append(Finding(
                    path, lineno, "high", "duplicate-key",
                    "key %r already appeared at this level; most parsers "
                    "silently keep only the last one" % norm_key, norm_key))
            else:
                frames[-1][1].add(norm_key)
        else:
            frames.append([eff_indent, {norm_key}])

        _check_scalar(findings, path, lineno, key, is_key=True)

        if BLOCK_SCALAR.match(value):
            block_indent = indent
            continue
        # Empty value is a nested map or an explicit null. Normal either
        # way, not a trap worth flagging.
        _check_value(findings, path, lineno, value)

    return findings


def iter_files(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in sorted(files):
                    if os.path.splitext(name)[1].lower() in YAML_EXT:
                        yield os.path.join(root, name)


def scan_paths(paths):
    findings, scanned = [], 0
    for path in iter_files(paths):
        try:
            with open(path, "rb") as fh:
                text = fh.read().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        findings.extend(scan_text(text, path))
    return findings, scanned


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="yaml-traps",
        description="Flag YAML values that don't mean what they look like.")
    ap.add_argument("paths", nargs="*", default=["."],
                    help="files or directories (default: .)")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "never"],
                    default="medium",
                    help="exit 1 when a finding at or above this severity "
                         "exists (default: medium)")
    args = ap.parse_args(argv)

    findings, scanned = scan_paths(args.paths)
    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print("%s:%d  %-6s  %-16s  %s" % (f.path, f.line, f.severity, f.rule, f.message))
        if findings:
            print()
        print("%d finding(s) in %d file(s) scanned" % (len(findings), scanned))
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
