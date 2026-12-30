"""Tests written from the NEW survivors of nightly mutation run 159 (after the 2.1.0 Errant CLI standard): the hint texts
of every error _main reports, the parser defaults (--profile l2, --fail-on high, --timeout 10) and the --fail-on help
extra, and two strings of judge_algorithms. Each assertion is the exact text a user sees."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sshd_audit as sa  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = sa.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TestErrorHints(unittest.TestCase):
    def test_bad_remote_spec(self):
        rc, out, err = run(["--remote", "host:abc"])
        self.assertEqual(rc, 2)
        self.assertEqual(err, "sshd-hardening-auditor: error: --remote 'host:abc' is not HOST[:PORT] "
                              "(write it like server.example.com:22)\n")

    def test_unreachable_remote(self):
        with mock.patch.object(sa, "audit_remote", side_effect=OSError("boom")):
            rc, out, err = run(["--remote", "h.example:22"])
        self.assertEqual(rc, 2)
        self.assertEqual(err, "sshd-hardening-auditor: error: cannot scan h.example:22: boom "
                              "(check the host and port, that sshd listens there, and --timeout)\n"
                              "exit 2 (legacy: unreachable target)\n")

    def test_unreadable_config(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "nope_sshd_config")
            rc, out, err = run([missing, "--no-file-checks"])
        self.assertEqual(rc, 2)
        line = err.rstrip("\n")
        self.assertTrue(line.startswith("sshd-hardening-auditor: error: "), line)
        self.assertIn("nope_sshd_config", line)
        self.assertNotIn("None", line)
        self.assertTrue(line.endswith(" (check the path and its permissions; --live needs sshd installed and root)"), line)

    def _good_config(self, d):
        path = os.path.join(d, "sshd_config")
        with open(path, "w") as f:
            f.write("PermitRootLogin no\n")
        return path

    def test_html_not_writable(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "no", "such", "dir", "r.html")
            rc, out, err = run([self._good_config(d), "--no-file-checks", "--html", bad])
        self.assertEqual(rc, 2)
        self.assertTrue(err.startswith("sshd-hardening-auditor: error: cannot write --html file: "), err)
        self.assertTrue(err.endswith(" (check the directory exists and is writable)\n"), err)

    def test_fix_not_writable(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "no", "such", "dir", "fix.conf")
            rc, out, err = run([self._good_config(d), "--no-file-checks", "--fix", bad])
        self.assertEqual(rc, 2)
        self.assertTrue(err.startswith("sshd-hardening-auditor: error: cannot write --fix file: "), err)
        self.assertTrue(err.endswith(" (check the directory exists and is writable)\n"), err)


class TestParserDefaults(unittest.TestCase):
    def test_defaults(self):
        args = sa.build_parser().parse_args(["cfg"])
        self.assertEqual(args.profile, "l2")
        self.assertEqual(args.fail_on, "high")
        self.assertEqual(args.timeout, 10)

    def test_fail_on_help_extra(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"COLUMNS": "200", "NO_COLOR": "1"}):
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit):
                    sa.main(["--help"])
        flat = " ".join(out.getvalue().split())
        self.assertIn("exit 1 when a finding is at or above this severity; never = always exit 0 for findings "
                      "(default high). Severity is HIGH, MEDIUM or LOW, shown in brackets in the report.", flat)
        self.assertIn("(default 10)", flat)


class TestJudgeAlgorithmsStrings(unittest.TestCase):
    def test_weak_rationale_and_pq_expected(self):
        res = sa.judge_algorithms({"ciphers": ["3des-cbc"], "kexalgorithms": ["curve25519-sha256"]})
        cipher = [r for r in res if r["key"] == "ciphers"][0]
        self.assertTrue(cipher["rationale"].startswith("Weak cipher algorithm(s) permitted: 3des-cbc ("), cipher["rationale"])
        pq = [r for r in res if r["key"] == "post-quantum-kex"][0]
        self.assertEqual(pq["expected"], "sntrup761x25519-sha512 or mlkem768x25519-sha256")


if __name__ == "__main__":
    unittest.main()
