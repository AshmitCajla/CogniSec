"""The test runner must not report a pass without evidence. Each case is a way one could slip through."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import run_tests as rt  # noqa: E402

SUITE = {"min": 3, "allow_skips": ["dataset missing"]}


def line(**kw):
    base = {"passed": 5, "failed": 0, "errors": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "deselected": 0,
            "skip_reasons": []}
    return "CS_RESULT " + json.dumps({**base, **kw}) + "\n"


def status(suite, code, text):
    return rt.judge(suite, code, text)[0]


def test_a_real_pass_is_a_pass():
    assert status(SUITE, 0, "....\n" + line()) == rt.PASSED
    assert status(SUITE, 0, line(skipped=1, skip_reasons=["dataset missing"])) == rt.PASSED


@pytest.mark.parametrize("code,text", [
    (0, ""), (0, "5 passed in 1s"),                         # no result line: perhaps nothing ran
    (0, line(passed=0)), (0, line(passed=2)),               # nothing ran, or too little
    (1, line()), (124, line()), (127, line()), (-9, line()),    # the command failed, although tests passed
    (0, line(failed=1)), (0, line(errors=1)),               # the wrapper hid a failure
    (0, line(skipped=1, skip_reasons=["needs root"])),      # a skip nobody approved
    (0, line(deselected=4)), (0, line(xfailed=1)), (0, line(xpassed=1)),
    (0, line() + line()),                                   # which run is it?
    (3, line()),                                            # "blocked" needs an explanation
], ids=str)
def test_everything_else_is_a_failure(code, text):
    assert status(SUITE, code, text) == rt.FAILED


def test_blocked_is_never_a_pass():
    assert status(SUITE, 3, "BLOCKED: Docker is not running\n") == rt.BLOCKED
    assert status(SUITE, 0, "BLOCKED: Docker is not running\n") == rt.FAILED


def test_scripts_are_judged_by_their_checks_not_only_their_exit_code():
    s = {"kind": "script", "min": 2}
    assert status(s, 0, "PASS  a\nPASS  b\n") == rt.PASSED
    for code, text in ((0, ""), (0, "PASS  a\n"), (0, "PASS  a\nPASS  b\nFAIL  c\n"), (1, "PASS  a\nPASS  b\n"),
                       (0, "ALL PASSED\n")):
        assert status(s, code, text) == rt.FAILED, text


def test_scanners_must_show_that_they_ran():
    every = rt.suites("image")
    good = {"pip-audit": "No known vulnerabilities found", "npm-audit": "found 0 vulnerabilities",
            "lint": "All checks passed!", "secrets": "21 commits scanned.\nno leaks found",
            "image-scan": "x (debian 13)\nTotal: 0 (HIGH: 0, CRITICAL: 0)"}
    for name, text in good.items():
        assert status(every[name], 0, text) == rt.PASSED, name
        assert status(every[name], 0, "") == rt.FAILED, name
        assert status(every[name], 1, text) == rt.FAILED, name
    assert status(every["secrets"], 0, "0 commits scanned.\nno leaks found") == rt.FAILED
    assert status(every["secrets"], 0, "\x1b[90m12 commits scanned\x1b[0m\nno leaks found") == rt.PASSED


def test_every_group_uses_suites_that_exist_and_release_check_has_them_all():
    every = rt.suites("image")
    assert all(n in every for names in rt.GROUPS.values() for n in names)
    assert set(rt.GROUPS["release-check"]) == set(every)
    for name, s in every.items():
        assert s.get("min", 0) > 0 or s.get("expect"), name
        assert not s["cmd"][0].startswith("./") or os.access(os.path.join(ROOT, s["cmd"][0]), os.X_OK), name


def test_a_release_needs_every_suite_to_pass_on_the_same_commit():
    import release
    good = {"group": "release-check", "commit": "abc", "uncommitted_changes": False, "exit_code": 0,
            "results": [{"suite": s, "status": rt.PASSED} for s in rt.GROUPS["release-check"]]}
    assert release.check_results(good, "abc") is None
    one_bad = [{**good["results"][0], "status": rt.BLOCKED}, *good["results"][1:]]
    for change in ({"group": "security-test"}, {"commit": "old"}, {"uncommitted_changes": True}, {"exit_code": 3},
                   {"uncommitted_changes": None}, {"results": one_bad}, {"results": good["results"][1:]}, {"results": []},
                   {"results": [*good["results"], good["results"][0]]}):
        assert release.check_results({**good, **change}, "abc"), change


@pytest.mark.parametrize("body,passed,failed,skipped", [
    ("def test_a(): pass\ndef test_b(): assert 0\n", 1, 1, 0),
    ("import pytest\n@pytest.mark.skip(reason='because')\ndef test_a(): pass\n", 0, 0, 1),
    ("", 0, 0, 0)])
def test_the_result_line_matches_a_real_pytest_run(tmp_path, body, passed, failed, skipped):
    (tmp_path / "test_x.py").write_text(body)
    with open(os.path.join(ROOT, "tests", "conftest.py")) as f:
        (tmp_path / "conftest.py").write_text(f.read())
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tmp_path)],
                       capture_output=True, text=True, cwd=tmp_path)
    got = json.loads(next(x for x in r.stdout.splitlines() if x.startswith("CS_RESULT "))[10:])
    assert (got["passed"], got["failed"], got["skipped"]) == (passed, failed, skipped)
    if skipped:
        assert got["skip_reasons"] == ["because"]
    assert status({"min": 1}, r.returncode, r.stdout) == rt.FAILED
