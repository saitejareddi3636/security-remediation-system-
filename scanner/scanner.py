import re
import uuid
from pathlib import Path

RULE_EVAL_EXEC = "eval_or_exec"
RULE_MD5 = "hashlib_md5"
RULE_DEBUG = "debug_true"
RULE_AWS_KEY = "aws_key_pattern"

RULES = [
    (RULE_EVAL_EXEC, "high", re.compile(r"\b(eval|exec)\s*\(")),
    (RULE_MD5, "medium", re.compile(r"hashlib\.md5\s*\(")),
    (RULE_DEBUG, "medium", re.compile(r"DEBUG\s*=\s*True\b")),
    (RULE_AWS_KEY, "high", re.compile(r"AKIA[0-9A-Z]{16}")),
]


def scan_directory(root_path: str) -> list[dict]:
    results = []
    root = Path(root_path)
    for py_file in root.rglob("*.py"):
        rel_path = str(py_file.relative_to(root))
        try:
            text = py_file.read_text()
        except (IOError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            for rule_id, severity, pattern in RULES:
                if pattern.search(line):
                    results.append(
                        {
                            "id": str(uuid.uuid4()),
                            "rule_id": rule_id,
                            "severity": severity,
                            "file_path": rel_path,
                            "line_start": str(i),
                            "line_end": str(i),
                            "message": f"Found {rule_id}: {line.strip()[:80]}",
                        }
                    )
    return results
