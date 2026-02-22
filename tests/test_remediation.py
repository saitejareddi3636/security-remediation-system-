import os

from remediation.patcher import remediate
from scanner.scanner import RULE_AWS_KEY, RULE_DEBUG, RULE_EVAL_EXEC, RULE_MD5

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "sample_repo")


def test_remediate_md5():
    vuln = {
        "rule_id": RULE_MD5,
        "file_path": "utils.py",
        "line_start": "5",
        "line_end": "6",
    }
    result = remediate(vuln, FIXTURE_PATH)
    assert result["remediation_result"] == "patched"
    patch = result.get("patch") or ""
    assert "hashlib.sha256" in patch
    assert "+" in patch and "sha256" in patch


def test_remediate_debug():
    vuln = {
        "rule_id": RULE_DEBUG,
        "file_path": "config.py",
        "line_start": "1",
        "line_end": "1",
    }
    result = remediate(vuln, FIXTURE_PATH)
    assert result["remediation_result"] == "patched"
    assert "DEBUG=False" in (result.get("patch") or "")


def test_remediate_aws_key():
    vuln = {
        "rule_id": RULE_AWS_KEY,
        "file_path": "creds.py",
        "line_start": "1",
        "line_end": "1",
    }
    result = remediate(vuln, FIXTURE_PATH)
    assert result["remediation_result"] == "patched"
    assert "os.getenv" in (result.get("patch") or "")


def test_remediate_eval_exec_manual():
    vuln = {
        "rule_id": RULE_EVAL_EXEC,
        "file_path": "unsafe.py",
        "line_start": "2",
        "line_end": "2",
    }
    result = remediate(vuln, FIXTURE_PATH)
    assert result["remediation_result"] == "manual_review"
    assert result.get("patch") is None


def test_remediate_invalid_file():
    vuln = {
        "rule_id": RULE_MD5,
        "file_path": "nonexistent.py",
        "line_start": "1",
        "line_end": "1",
    }
    result = remediate(vuln, FIXTURE_PATH)
    assert result["remediation_result"] == "not_supported"
