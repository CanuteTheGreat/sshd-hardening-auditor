"""Tests for the Errant CLI standard (docs/CLI-STANDARD.md): --fail-on, --timeout, errors, help, legacy exit line.
Real files and localhost sockets only."""
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
from contract_support import run_cli  # noqa: E402
from test_cli_contract import CLEAN, TOOL  # noqa: E402
import sshd_audit  # noqa: E402

HIGH = CLEAN.replace("PermitRootLogin no", "PermitRootLogin yes")
MEDIUM = CLEAN.replace("MaxAuthTries 3", "MaxAuthTries 10")
LOW = CLEAN.replace("LogLevel VERBOSE", "LogLevel QUIET")
# today's (2.0.0) exit code per config and --fail-on value: high / medium / low / never
EXPECTED = {
    "clean": (CLEAN, {"high": 0, "medium": 0, "low": 0, "never": 0}),
    "low": (LOW, {"high": 0, "medium": 0, "low": 1, "never": 0}),
    "medium": (MEDIUM, {"high": 0, "medium": 1, "low": 1, "never": 0}),
    "high": (HIGH, {"high": 1, "medium": 1, "low": 1, "never": 0}),
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def cfg(self, text):
        path = os.path.join(self.tmp, "sshd_config")
        with open(path, "w") as f:
            f.write(text)
        return path


class TestFailOn(Base):
    def test_every_value_gives_the_documented_exit_code(self):
        for name, (text, codes) in EXPECTED.items():
            for level, want in codes.items():
                with self.subTest(config=name, fail_on=level):
                    rc, out, err = run_cli(TOOL, ["--no-file-checks", "--fail-on", level, self.cfg(text)])
                    self.assertEqual(rc, want, err)

    def test_default_is_high(self):
        for name, (text, codes) in EXPECTED.items():
            rc, _, _ = run_cli(TOOL, ["--no-file-checks", self.cfg(text)])
            self.assertEqual(rc, codes["high"], name)

    def test_no_aliases_and_typo_is_suggested(self):
        rc, out, err = run_cli(TOOL, ["--fail-on", "hihg", self.cfg(CLEAN)])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("sshd-hardening-auditor: error: invalid value 'hihg' for --fail-on", err)
        self.assertIn("did you mean 'high'?", err)

    def test_json_exit_code_follows_fail_on(self):
        import json
        rc, out, _ = run_cli(TOOL, ["--no-file-checks", "--json", "--fail-on", "low", self.cfg(LOW)])
        self.assertEqual((rc, json.loads(out)["exit_code"]), (1, 1))


class TestTimeout(Base):
    def silent_server(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        held = []

        def accept():
            try:
                while True:
                    held.append(srv.accept()[0])  # accepts and never says a word
            except OSError:
                pass
        threading.Thread(target=accept, daemon=True).start()

        def close():
            srv.close()
            for c in held:
                c.close()
        self.addCleanup(close)
        return srv.getsockname()[1]

    def test_timeout_limits_the_remote_read(self):
        port = self.silent_server()
        t0 = time.time()
        rc, out, err = run_cli(TOOL, ["--remote", "127.0.0.1:%d" % port, "--timeout", "0.5"])
        self.assertEqual((rc, out), (2, ""))
        self.assertLess(time.time() - t0, 8)
        self.assertIn("sshd-hardening-auditor: error: cannot scan 127.0.0.1:%d: " % port, err)
        self.assertIn("exit 2 (legacy: unreachable target)", err)

    def test_timeout_value_is_checked(self):
        for bad in ("0", "-1", "abc", "nan"):
            rc, out, err = run_cli(TOOL, ["--remote", "127.0.0.1:9", "--timeout", bad])
            self.assertEqual((rc, out), (2, ""), bad)
            self.assertIn("sshd-hardening-auditor: error:", err)

    def test_default_timeout_is_10_in_help(self):
        rc, out, err = run_cli(TOOL, ["--help"])
        self.assertIn("--timeout SECONDS", out)
        self.assertIn("(default 10)", " ".join(out.split()))


class TestStandard(Base):
    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = run_cli(TOOL, [])
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith("usage: sshd-hardening-auditor"), err[:60])
        self.assertIn("Exit codes:", err)

    def test_other_arguments_still_default_to_etc_ssh(self):
        rc, out, err = run_cli(TOOL, ["--no-file-checks", "--json", "--fail-on", "never"])
        # either audits /etc/ssh/sshd_config or reports that it cannot read it; never the help
        self.assertNotIn("usage:", err)
        self.assertIn(rc, (0, 2))

    def test_typo_in_a_flag_is_suggested_and_abbreviations_are_refused(self):
        rc, out, err = run_cli(TOOL, ["--no-file-check", self.cfg(CLEAN)])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("error: unknown option --no-file-check (did you mean --no-file-checks?", err)
        rc, out, err = run_cli(TOOL, ["--fail", "never", self.cfg(CLEAN)])
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --fail", err)

    def test_help_is_at_most_80_columns_with_wide_terminal(self):
        rc, out, err = run_cli(TOOL, ["--help"], env={"COLUMNS": "200", "NO_COLOR": "1"})
        self.assertEqual(rc, 0)
        self.assertLessEqual(max(len(line) for line in out.splitlines()), 80)

    def test_help_has_no_tool_title_and_names_the_command(self):
        rc, out, err = run_cli(TOOL, ["--help"])
        self.assertNotIn("sshd-audit ", out)
        self.assertNotIn("sshd_audit.py", out)
        summary = out.split("\n\n")[1].replace("\n", " ")
        self.assertRegex(summary, r"^Audit .*\.$")
        for group in ("Target:", "Output:", "Failing:", "Network:", "Examples:", "Exit codes:"):
            self.assertIn("\n" + group + "\n", out)
        examples = [ln for ln in out.splitlines() if ln.startswith("  $ ")]
        self.assertTrue(2 <= len(examples) <= 4, examples)
        self.assertTrue(all("sshd-hardening-auditor" in ln for ln in examples))
        for code in "0123":
            self.assertRegex(out, r"\n  %s  " % code)

    def test_version_names_the_command(self):
        rc, out, err = run_cli(TOOL, ["--version"])
        self.assertEqual(out.strip(), "sshd-hardening-auditor " + sshd_audit.__version__)
        self.assertEqual(sshd_audit.__version__, "2.1.0")

    def test_every_error_line_uses_the_one_style(self):
        style = re.compile(r"^sshd-hardening-auditor: error: .+ \(.+\)$")
        cases = [
            [os.path.join(self.tmp, "missing")],
            ["--no-file-checks", "--html", os.path.join(self.tmp, "no", "r.html"), self.cfg(CLEAN)],
            ["--no-file-checks", "--fix", os.path.join(self.tmp, "no", "f"), self.cfg(CLEAN)],
            ["--remote", "127.0.0.1:notaport"],
            ["--bogus"],
            ["--profile", "l9", self.cfg(CLEAN)],
        ]
        for args in cases:
            with self.subTest(args=args):
                rc, out, err = run_cli(TOOL, args)
                self.assertEqual(rc, 2)
                first = [ln for ln in err.splitlines() if ln.startswith("sshd-hardening-auditor:")]
                self.assertTrue(first, err)
                for ln in first:
                    self.assertRegex(ln, style)
                self.assertNotIn("ERROR", err)

    def test_unexpected_error_is_exit_3_with_one_line(self):
        rc, out, err = run_cli(TOOL, ["--no-file-checks", self.cfg(CLEAN)], env={"ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertRegex(err, r"^sshd-hardening-auditor: error: unexpected RuntimeError: .* \(.*\)\n$")

    def test_legacy_line_only_for_unreachable_remote(self):
        rc, out, err = run_cli(TOOL, [os.path.join(self.tmp, "missing")])
        self.assertEqual(rc, 2)
        self.assertNotIn("legacy", err)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        rc, out, err = run_cli(TOOL, ["--remote", "127.0.0.1:%d" % port, "--timeout", "2"])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err.strip().splitlines()[-1], "exit 2 (legacy: unreachable target)")


if __name__ == "__main__":
    unittest.main()
