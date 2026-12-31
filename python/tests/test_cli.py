import io
import json
import os
import tempfile
import unittest

import _bootstrap  # noqa: F401
from secret_scrub import cli  # noqa: E402

GH = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"


def run(args, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, stdin=io.StringIO(stdin_text), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_version(self):
        code, out, _ = run(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "secret-scrub 1.0.0 \u2014 by Badhon EditzX (MIT License)\n")

    def test_help(self):
        code, out, _ = run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("Usage:", out)
        self.assertIn("Badhon EditzX", out)
        self.assertIn("--allowlist-file <file>", out)

    def test_list_rules(self):
        code, out, _ = run(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("github-token", out)
        self.assertIn("generic-entropy", out)

    def test_redacts_stdin(self):
        code, out, err = run([], f"token {GH}\n")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"^token \[REDACTED:github-token:[0-9a-f]{8}\]\n$")
        self.assertEqual(err, "")

    def test_redacts_files_in_order(self):
        a = self.write("a.log", f"first {GH}\n")
        b = self.write("b.log", "second password=hunter2pass\n")
        code, out, _ = run([a, b])
        self.assertEqual(code, 0)
        self.assertRegex(
            out,
            r"^first \[REDACTED:github-token:[0-9a-f]{8}\]\nsecond password=\[REDACTED:sensitive-kv:[0-9a-f]{8}\]\n$",
        )

    def test_mode_flags(self):
        self.assertRegex(run(["--mode", "hash"], GH)[1], r"^\[REDACTED:[0-9a-f]{8}\]$")
        self.assertEqual(run(["-m", "plain"], GH)[1], "[REDACTED]")
        self.assertEqual(run(["--mode=mask"], GH)[1], "ghp_\u202678")

    def test_check_exit_1_with_findings(self):
        path = self.write("check.log", f"ok\nsecret {GH}\n")
        code, out, err = run(["--check", path])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("secret-scrub: 1 secret(s) found", err)
        self.assertIn(":2:8  github-token  [", err)

    def test_check_exit_0_clean(self):
        code, _, err = run(["--check"], "nothing here\n")
        self.assertEqual(code, 0)
        self.assertIn("no secrets found", err)

    def test_json_report(self):
        code, out, _ = run(["--json"], f"x\n{GH}\n")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["tool"], "secret-scrub")
        self.assertEqual(report["version"], "1.0.0")
        self.assertEqual(report["author"], "Badhon EditzX")
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["files"][0]["path"], "<stdin>")
        finding = report["files"][0]["findings"][0]
        self.assertEqual(finding["rule"], "github-token")
        self.assertEqual(finding["line"], 2)
        self.assertEqual(finding["column"], 1)
        self.assertRegex(finding["hash"], r"^[0-9a-f]{8}$")

    def test_sarif_report(self):
        path = self.write("sarif.log", f"token {GH}\n")
        code, out, _ = run(["--sarif", path])
        self.assertEqual(code, 1)
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "secret-scrub")
        self.assertEqual(driver["version"], "1.0.0")
        self.assertTrue(any(r["id"] == "github-token" for r in driver["rules"]))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "github-token")
        self.assertEqual(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1
        )

    def test_custom_rules_file(self):
        rules = self.write(
            "rules.json",
            json.dumps({"rules": [{"id": "acme-token", "regex": "acme_[A-Za-z0-9]{16}", "flags": "g"}]}),
        )
        code, out, _ = run(["--rules", rules], "id acme_AbCdEfGh12345678\n")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"^id \[REDACTED:acme-token:[0-9a-f]{8}\]\n$")

    def test_disable_and_only(self):
        self.assertEqual(run(["--disable", "github-token"], GH)[1], GH)
        self.assertEqual(run(["--only", "github-token"], "password=hunter2pass\n")[1], "password=hunter2pass\n")
        self.assertRegex(run(["--only", "generic-entropy"], f"token {GH}\n")[1], r"\[REDACTED:generic-entropy:")

    def test_no_entropy(self):
        text = "the api key is Xk9fQ2mZ7pL4vR8tW3yB6nJ1cH5sD0aE ok\n"
        self.assertIn("generic-entropy", run([], text)[1])
        self.assertEqual(run(["--no-entropy"], text)[1], text)

    def test_bad_usage_exit_2(self):
        code, _, err = run(["--bogus"])
        self.assertEqual(code, 2)
        self.assertIn("unknown option: --bogus", err)

        code, _, err = run([os.path.join(self.dir, "nope.log")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

        code, _, err = run(["--check", "--json"], "x")
        self.assertEqual(code, 2)
        self.assertIn("choose only one", err)

        code, _, err = run(["--mode", "bogus"], "x")
        self.assertEqual(code, 2)
        self.assertIn("unknown mode", err)

        code, _, err = run(["--entropy-threshold", "abc"], "x")
        self.assertEqual(code, 2)
        self.assertIn("invalid number", err)

        code, _, err = run(["--mode"])
        self.assertEqual(code, 2)
        self.assertIn("missing value", err)


    def allowlist_rule_args(self):
        # Keep the fixture words synthetic, not credential-shaped.
        rules = self.write("allowlist-rule.json", json.dumps([
            {"id": "fixture-word", "regex": "fixture-[A-Za-z]+", "flags": "g"},
        ]))
        return ["--rules", rules, "--only", "fixture-word"]

    def test_allowlist_file_exact_values_from_repeated_utf8_files(self):
        a = os.path.join(self.dir, "allowlist one.txt")
        b = os.path.join(self.dir, "allowlist two.txt")
        with open(a, "wb") as fh:
            fh.write("\ufeff  fixture-alpha\t\r\n\r\n  # fixture-other\r\nfixture-.*\r\n".encode("utf-8"))
        with open(b, "wb") as fh:
            fh.write(b"fixture-beta\rfixture-alpha\n#" + b" " * 100000 + b"comment")
        args = self.allowlist_rule_args() + ["--allowlist-file", a, f"--allowlist-file={b}", "--mode", "plain"]
        code, out, err = run(args, "fixture-alpha fixture-beta fixture-other fixture-Alpha")
        self.assertEqual((code, out, err), (0, "fixture-alpha fixture-beta [REDACTED] [REDACTED]", ""))
        source = self.write("allowlist-example.log", "fixture-beta fixture-other")
        self.assertEqual(run(args + [source]), (0, "fixture-beta [REDACTED]", ""))

    def test_allowlist_file_reports_and_exit_codes(self):
        allow = self.write("reports-allow.txt", "fixture-alpha\n")
        args = self.allowlist_rule_args() + ["--allowlist-file", allow]
        for mode in ("--check", "--json", "--sarif"):
            with self.subTest(mode=mode):
                code, out, err = run(args + [mode], "fixture-alpha fixture-other")
                self.assertEqual(code, 1)
                self.assertNotRegex(out + err, r"fixture-alpha|fixture-other")
                if mode == "--check":
                    self.assertEqual(out, "")
                    self.assertIn("1 secret(s) found", err)
                    self.assertIn(":1:15  fixture-word", err)
                elif mode == "--json":
                    report = json.loads(out)
                    self.assertEqual(report["total"], 1)
                    self.assertEqual(report["files"][0]["findings"][0]["column"], 15)
                else:
                    results = json.loads(out)["runs"][0]["results"]
                    self.assertEqual(len(results), 1)
                    self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startColumn"], 15)
                code, out, err = run(args + [mode], "fixture-alpha")
                self.assertEqual(code, 0)
                self.assertNotIn("fixture-alpha", out + err)

    def test_allowlist_file_empty_and_absent(self):
        empty = self.write("empty-allow.txt", "\n  \t\n# fixture-alpha\n")
        args = self.allowlist_rule_args() + ["--mode", "plain"]
        self.assertEqual(run(args, "fixture-alpha")[1], "[REDACTED]")
        self.assertEqual(run(args + ["--allowlist-file", empty], "fixture-alpha")[1], "[REDACTED]")

    def test_allowlist_file_errors_fail_closed(self):
        invalid = os.path.join(self.dir, "invalid-allow.txt")
        valid = self.write("valid-allow.txt", "fixture-alpha\n")
        with open(invalid, "wb") as fh:
            fh.write(b"fixture-alpha\n\xff")
        for args in (
            ["--allowlist-file"], ["--allowlist-file="], ["--allowlist-file", "--check"],
            ["--allowlist-file", os.path.join(self.dir, "missing-allow.txt")],
            ["--allowlist-file", self.dir],
            ["--allowlist-file", valid, "--allowlist-file", invalid],
        ):
            with self.subTest(args=args):
                code, out, err = run(self.allowlist_rule_args() + args, "fixture-alpha")
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("allowlist", err)
                self.assertNotIn("fixture-alpha", err)

if __name__ == "__main__":
    unittest.main()
