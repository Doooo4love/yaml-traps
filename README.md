# yaml-traps

`country: NO` does not mean Norway. Not everywhere, anyway.

In YAML 1.1, `NO` is a boolean. PyYAML still parses it as `False`, so a
config listing country codes quietly turns Norway into `false` and nobody
notices until something downstream breaks in a way that makes no sense.
YAML 1.2 fixed this, which almost helps, except now the same file means
different things depending on which parser reads it. Same story with the
`on:` key at the top of every GitHub Actions workflow: a 1.1 parser reads
that key as the boolean `true`. People have lost real hours to both of
these. I know I have stared at the Norway one before.

yaml-traps scans YAML files for values like that. Things that look like
plain strings but parse as booleans, octal numbers, dates, base-60 numbers,
nulls, or syntax errors waiting for the wrong parser. It does not parse
your YAML with a real parser, on purpose. It reads lines, so it still works
on files a parser would reject outright, and there is no dependency to
install. Standard-library Python, 3.8 and up.

```bash
git clone https://github.com/Doooo4love/yaml-traps
cd yaml-traps
pip install .
yaml-traps path/to/your/repo
```

Or skip the install:

```bash
python3 -m yaml_traps path/to/your/repo
```

Point it at files or directories. Directories are walked for `.yml` and
`.yaml` files, skipping `.git`, `node_modules`, virtualenvs and the usual
suspects. There is a deliberately terrible example file in the repo:

```bash
yaml-traps examples/bad.yml
```

```
examples/bad.yml:2  high    bool-1.1          'NO' as a value: YAML 1.1 parsers read boolean false, YAML 1.2 reads the string; quote it if you mean the string: "NO" (the Norway problem: NO is Norway's country code)
examples/bad.yml:3  high    bool-1.1          'on' as a key: YAML 1.1 parsers read boolean true, YAML 1.2 reads the string; quote it if you mean the string: "on" (GitHub Actions workflows hit exactly this: the key becomes true)
examples/bad.yml:4  high    leading-zero      '01234': YAML 1.1 reads this as octal 668, YAML 1.2 as decimal 1234; zip codes and IDs lose the leading zero; quote it if you mean the string: "01234"
examples/bad.yml:5  high    leading-zero      '017': YAML 1.1 reads this as octal 15, YAML 1.2 as decimal 17; zip codes and IDs lose the leading zero; quote it if you mean the string: "017"
examples/bad.yml:6  medium  sexagesimal       '1:30': YAML 1.1 reads this base-60, as the number 90, not a time or ratio string; quote it if you mean the string: "1:30"
examples/bad.yml:7  low     timestamp         '2026-12-13': some parsers turn this into a date/datetime object, others leave a string; quote it if you mean the string: "2026-12-13"
examples/bad.yml:8  low     special-float     '.inf' parses as a float infinity/NaN in YAML, not a string; quote it if you mean the string: ".inf"
examples/bad.yml:9  low     underscore-number  '1_000': some parsers read the number 1000, others the string; quote it if you mean the string: "1_000"
examples/bad.yml:10  medium  anchor-alias      '*hunter2' starts with '*', so YAML reads it as an alias reference, not a plain string; quote it if you mean the string: "*hunter2"
examples/bad.yml:11  medium  anchor-alias      '@username' starts with '@', so YAML reads it as a reserved indicator, not a plain string; quote it if you mean the string: "@username"
examples/bad.yml:12  medium  null-word         'null' as a value parses as null/None, not a string; quote it if you mean the string: "null"
examples/bad.yml:13  medium  colon-in-value    unquoted value 'meeting at 3: 30' contains ': ', which usually breaks parsing or truncates the string; quote it if you mean the string: "meeting at 3: 30"
examples/bad.yml:15  high    duplicate-key     key 'name' already appeared at this level; most parsers silently keep only the last one
examples/bad.yml:17  high    tab-indent        tab used for indentation; YAML forbids it and parsers error or misread the nesting, use spaces
examples/bad.yml:18  high    bool-1.1          'NO' as a value: YAML 1.1 parsers read boolean false, YAML 1.2 reads the string; quote it if you mean the string: "NO" (the Norway problem: NO is Norway's country code)

15 finding(s) in 1 file(s) scanned
```

And `examples/good.yml` is the same config with quotes where they matter.
It comes back clean.

## What it flags

- **YAML 1.1 booleans** (`y`, `yes`, `on`, `n`, `no`, `off`, in their
  various capitalizations) as values or keys. High severity. `true` and
  `false` are left alone, they mean the same thing in both versions.
- **Leading zeros** like `01234` or `017`. 1.1 reads octal, so `017`
  becomes 15, and a zip code loses its zero either way. `08` is worse,
  it is not even valid octal.
- **Duplicate keys** at the same level. Most parsers silently keep the
  last one. The first one might as well not exist.
- **Tab indentation.** YAML forbids it, full stop.
- **Sexagesimal numbers**: `1:30` is 90 in YAML 1.1. If you meant a time
  or a ratio, quote it.
- **Null words** (`null`, `~`) where a string might have been intended.
  An empty value after a key is normal and not flagged.
- **Values starting with `*`, `&`, `!`, `%`, `@` or a backtick.** Those
  are alias, anchor, tag and reserved indicators. `password: *hunter2`
  is an alias reference to an anchor that does not exist, and
  `handle: @username` is a parse error in a trench coat.
- **A colon followed by a space inside an unquoted value**, like
  `note: meeting at 3: 30`. Usually a parse error or a truncated string.
  URLs are fine, they do not have the space.
- Lower severity, because they are more about parsers disagreeing than
  outright lying: **dates** (`2026-12-13` becomes a date object in some
  parsers, stays a string in others), **`.inf` / `.nan`**, and
  **underscore numbers** like `1_000`.

Quoted scalars are never flagged. That is the whole fix, most of the time,
and the messages say so. Content inside block scalars (`|` and `>`) is
literal text and is skipped, and a line with a `yaml-ok` comment is
skipped too, for the rare case where the trap is there on purpose and you
have made your peace with it.

Exit code is 1 when anything at or above `--fail-on` (default: medium)
turns up, so it drops into CI as-is. `--format json` gives you a list of
objects with path, line, severity, rule, message and value, if you want
to feed it to something else. This repo's own CI runs it on the repo
itself. Yes, the workflow file quotes its `"on":` key. It has to. The
tool would flag it otherwise, which would be a bit embarrassing.

## Honest limitations

It is a line scanner, not a YAML parser, and it will not pretend
otherwise. Multi-line plain scalars, flow mappings spread over several
lines, complex `?` keys, anchors defined in one place and merged in
another: best effort at most, and some of it will slip past. Duplicate
detection tracks indentation, so weird-but-valid nesting can confuse it.
A standalone `&anchor` or `!tag` gets flagged even when you meant it,
because from one line there is no way to tell that apart from someone
typing a password that starts with a symbol. That is what `yaml-ok` is
for. And it only flags things that are ambiguous or parser-dependent. It
will not tell you whether `yes` in your file was meant as a boolean. Only
you know that. It just makes sure you decided on purpose.

If it flags something legitimate in your repo, or misses a trap that bit
you, an issue with the example is genuinely useful. That is how the rule
list gets better.

## License

MIT
