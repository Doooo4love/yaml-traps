import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from yaml_traps.cli import main, scan_text


class ScanText(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in scan_text(text)]

    def test_norway_problem(self):
        findings = scan_text("country: NO\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "bool-1.1")
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("false", findings[0].message)
        self.assertIn("Norway", findings[0].message)

    def test_github_actions_on_key(self):
        findings = scan_text("on: [push]\n")
        self.assertEqual([f.rule for f in findings], ["bool-1.1"])
        self.assertIn("GitHub Actions", findings[0].message)

    def test_bool_words_but_not_true_false(self):
        for word in ("y", "Y", "yes", "Yes", "YES", "on", "On", "ON",
                     "n", "N", "no", "No", "NO", "off", "Off", "OFF"):
            self.assertIn("bool-1.1", self.rules("k: %s\n" % word), word)
        for word in ("true", "True", "TRUE", "false", "False", "FALSE"):
            self.assertEqual(self.rules("k: %s\n" % word), [], word)

    def test_quoted_scalars_are_safe(self):
        text = 'country: "NO"\n"on": [push]\nanswer: \'yes\'\nzip: "01234"\n'
        self.assertEqual(self.rules(text), [])

    def test_null_words_and_empty_value(self):
        self.assertIn("null-word", self.rules("k: null\n"))
        self.assertIn("null-word", self.rules("k: ~\n"))
        self.assertIn("null-word", self.rules("k: NULL\n"))
        # Empty value is a nested map, not a trap.
        self.assertEqual(self.rules("parent:\n  child: value\n"), [])

    def test_leading_zero_octal(self):
        findings = scan_text("mode: 017\n")
        self.assertEqual(findings[0].rule, "leading-zero")
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("octal 15", findings[0].message)
        self.assertIn("leading-zero", self.rules("zip: 01234\n"))
        self.assertEqual(self.rules("a: 0\nb: 0.5\nc: 42\n"), [])

    def test_leading_zero_invalid_octal(self):
        findings = scan_text("code: 08\n")
        self.assertEqual(findings[0].rule, "leading-zero")
        self.assertIn("not valid octal", findings[0].message)

    def test_sexagesimal(self):
        findings = scan_text("start: 1:30\n")
        self.assertEqual(findings[0].rule, "sexagesimal")
        self.assertIn("90", findings[0].message)
        self.assertIn("sexagesimal", self.rules("t: 12:34:56\n"))

    def test_timestamp_and_special_float_and_underscore(self):
        self.assertIn("timestamp", self.rules("d: 2026-12-13\n"))
        self.assertIn("timestamp", self.rules("d: 2026-12-13T10:00:00Z\n"))
        self.assertIn("special-float", self.rules("r: .inf\n"))
        self.assertIn("special-float", self.rules("r: -.inf\n"))
        self.assertIn("special-float", self.rules("r: .nan\n"))
        self.assertIn("underscore-number", self.rules("n: 1_000\n"))

    def test_anchor_alias_and_reserved_indicators(self):
        self.assertIn("anchor-alias", self.rules("password: *hunter2\n"))
        self.assertIn("anchor-alias", self.rules("k: &thing\n"))
        self.assertIn("anchor-alias", self.rules("k: !high\n"))
        self.assertIn("anchor-alias", self.rules("handle: @username\n"))
        self.assertIn("anchor-alias", self.rules("k: `tick`\n"))
        # An anchor with a real value after it is deliberate; the value
        # itself can still be a trap.
        self.assertEqual(self.rules("k: &anchor plain\n"), [])
        self.assertIn("bool-1.1", self.rules("k: &anchor NO\n"))

    def test_duplicate_key(self):
        self.assertIn("duplicate-key", self.rules("name: a\nname: b\n"))
        self.assertIn("duplicate-key",
                      self.rules("a:\n  x: 1\n  x: 2\n"))
        # Same key under different parents is fine.
        self.assertEqual(self.rules("a:\n  x: 1\nb:\n  x: 2\n"), [])
        # Same key in separate list items is fine.
        self.assertEqual(
            self.rules("- name: a\n  x: 1\n- name: b\n  x: 2\n"), [])

    def test_tab_indent(self):
        findings = scan_text("server:\n\thost: example.com\n")
        self.assertEqual([f.rule for f in findings], ["tab-indent"])
        self.assertEqual(findings[0].severity, "high")

    def test_colon_in_value_but_not_urls(self):
        self.assertIn("colon-in-value",
                      self.rules("note: meeting at 3: 30\n"))
        self.assertEqual(
            self.rules("url: https://example.com:8080/path\n"), [])

    def test_yaml_ok_suppresses_line(self):
        self.assertEqual(self.rules("country: NO  # yaml-ok\n"), [])

    def test_comments(self):
        # A trailing comment does not hide the trap before it.
        self.assertIn("bool-1.1", self.rules("country: NO  # Norway\n"))
        # A # inside quotes or glued to a word is not a comment.
        self.assertEqual(self.rules('greeting: "hello # world"\n'), [])
        self.assertEqual(self.rules("color: red#blue\n"), [])
        self.assertEqual(self.rules("# country: NO\nname: x\n"), [])

    def test_block_scalar_content_is_literal(self):
        text = "notes: |\n  country: NO\n  on: not a key\nname: x\n"
        self.assertEqual(self.rules(text), [])
        text = "notes: >\n  answer: yes\nname: x\n"
        self.assertEqual(self.rules(text), [])

    def test_list_items_and_flow_collections(self):
        self.assertIn("bool-1.1", self.rules("- NO\n- SE\n"))
        self.assertEqual(self.rules('- "NO"\n- SE\n'), [])
        self.assertIn("bool-1.1", self.rules("countries: [NO, SE]\n"))
        self.assertEqual(self.rules('countries: ["NO", "SE"]\n'), [])


class Cli(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_exit_codes_and_fail_on(self):
        with tempfile.TemporaryDirectory() as d:
            bad = self.write(d, "bad.yml", "country: NO\n")
            low = self.write(d, "low.yml", "d: 2026-12-13\n")
            good = self.write(d, "good.yml", 'country: "NO"\n')
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([bad]), 1)
                self.assertEqual(main([bad, "--fail-on", "never"]), 0)
                self.assertEqual(main([low]), 0)  # low is below medium
                self.assertEqual(main([low, "--fail-on", "low"]), 1)
                self.assertEqual(main([good]), 0)

    def test_json_format(self):
        with tempfile.TemporaryDirectory() as d:
            bad = self.write(d, "bad.yml", "country: NO\n")
            out = io.StringIO()
            with redirect_stdout(out):
                main([bad, "--format", "json"])
            data = json.loads(out.getvalue())
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["rule"], "bool-1.1")
            self.assertEqual(data[0]["severity"], "high")
            self.assertEqual(data[0]["line"], 1)
            self.assertEqual(data[0]["value"], "NO")
            self.assertIn("message", data[0])
            self.assertIn("path", data[0])

    def test_directory_scan_only_yaml_and_skips_git(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "a.yml", "country: NO\n")
            self.write(d, "b.txt", "country: NO\n")
            os.mkdir(os.path.join(d, ".git"))
            self.write(os.path.join(d, ".git"), "c.yml", "country: NO\n")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([d])
            self.assertEqual(code, 1)
            self.assertIn("1 finding(s) in 1 file(s) scanned", out.getvalue())


if __name__ == "__main__":
    unittest.main()
