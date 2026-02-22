import os

from scanner.scanner import RULE_AWS_KEY, RULE_DEBUG, RULE_EVAL_EXEC, RULE_MD5, scan_directory

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "sample_repo")


def test_scanner_finds_md5():
    results = scan_directory(FIXTURE_PATH)
    md5_findings = [r for r in results if r["rule_id"] == RULE_MD5]
    assert len(md5_findings) >= 1
    assert any("utils.py" in r["file_path"] for r in md5_findings)


def test_scanner_finds_debug():
    results = scan_directory(FIXTURE_PATH)
    debug_findings = [r for r in results if r["rule_id"] == RULE_DEBUG]
    assert len(debug_findings) >= 1
    assert any("config.py" in r["file_path"] for r in debug_findings)


def test_scanner_finds_aws_key():
    results = scan_directory(FIXTURE_PATH)
    aws_findings = [r for r in results if r["rule_id"] == RULE_AWS_KEY]
    assert len(aws_findings) >= 1
    assert any("creds.py" in r["file_path"] for r in aws_findings)


def test_scanner_finds_eval_exec():
    results = scan_directory(FIXTURE_PATH)
    eval_findings = [r for r in results if r["rule_id"] == RULE_EVAL_EXEC]
    assert len(eval_findings) >= 1
    assert any("unsafe.py" in r["file_path"] for r in eval_findings)


def test_scanner_output_format():
    results = scan_directory(FIXTURE_PATH)
    assert len(results) >= 1
    r = results[0]
    assert "id" in r
    assert "rule_id" in r
    assert "severity" in r
    assert "file_path" in r
    assert "line_start" in r
    assert "line_end" in r
    assert "message" in r
