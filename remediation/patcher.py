from pathlib import Path

from remediation.rules import build_patch, fix_aws_key, fix_debug, fix_md5
from scanner.scanner import RULE_AWS_KEY, RULE_DEBUG, RULE_EVAL_EXEC, RULE_MD5


def remediate(vuln: dict, repo_path: str) -> dict:
    rule_id = vuln["rule_id"]
    file_path = vuln["file_path"]
    line_start = int(vuln["line_start"])
    full_path = Path(repo_path) / file_path
    if not full_path.exists():
        return {
            "remediation_result": "not_supported",
            "patch": None,
            "notes": f"File not found: {file_path}",
        }
    content = full_path.read_text()
    lines = content.splitlines()
    if line_start < 1 or line_start > len(lines):
        return {
            "remediation_result": "not_supported",
            "patch": None,
            "notes": "Invalid line number",
        }
    line = lines[line_start - 1]
    if rule_id == RULE_EVAL_EXEC:
        return {
            "remediation_result": "manual_review",
            "patch": None,
            "notes": "eval/exec usage requires manual review",
        }
    hunks = []
    add_import = False
    if rule_id == RULE_MD5:
        hunk = fix_md5(content, line, line_start)
        if hunk:
            hunks.append(hunk)
    elif rule_id == RULE_DEBUG:
        hunk = fix_debug(content, line, line_start)
        if hunk:
            hunks.append(hunk)
    elif rule_id == RULE_AWS_KEY:
        hunk, needs_import = fix_aws_key(content, line, line_start)
        if hunk:
            hunks.append(hunk)
            add_import = needs_import
    else:
        return {
            "remediation_result": "not_supported",
            "patch": None,
            "notes": f"Unknown rule: {rule_id}",
        }
    if not hunks:
        return {"remediation_result": "not_supported", "patch": None, "notes": "No fix applied"}
    patch = build_patch(file_path, content, hunks, add_import)
    notes = f"Auto-fix for {rule_id}"
    return {"remediation_result": "patched", "patch": patch, "notes": notes}
