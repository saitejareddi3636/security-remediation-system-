import re


def fix_md5(content: str, line: str, line_num: int) -> str | None:
    if "hashlib.md5" not in line:
        return None
    new_line = re.sub(r"hashlib\.md5\s*\(", "hashlib.sha256(", line)
    if new_line == line:
        return None
    return make_patch_line(content, line_num, line, new_line)


def fix_debug(content: str, line: str, line_num: int) -> str | None:
    if "DEBUG" not in line or "= True" not in line:
        return None
    new_line = re.sub(r"DEBUG\s*=\s*True\b", "DEBUG=False", line)
    if new_line == line:
        return None
    return make_patch_line(content, line_num, line, new_line)


def fix_aws_key(content: str, line: str, line_num: int) -> tuple[str | None, bool]:
    match = re.search(r'["\']?(AKIA[0-9A-Z]{16})["\']?', line)
    if not match:
        return None, False
    replacement = 'os.getenv("AWS_ACCESS_KEY_ID", "")'
    new_line = re.sub(r'["\']?AKIA[0-9A-Z]{16}["\']?', replacement, line)
    patch = make_patch_line(content, line_num, line, new_line)
    has_import = "import os" in content or "from os import" in content
    return patch, not has_import


def fix_eval_exec() -> str:
    return "manual_review"


def make_patch_line(content: str, line_num: int, old: str, new: str) -> str:
    h = f"@@ -{line_num},1 +{line_num},1 @@\n"
    return h + f"-{old}\n+{new}\n"


def build_patch(file_path: str, content: str, hunks: list[str], add_import: bool = False) -> str:
    header = f"--- a/{file_path}\n+++ b/{file_path}\n"
    if add_import:
        lines = content.splitlines()
        first_line = lines[0] if lines else ""
        import_hunk = f"@@ -1,1 +1,2 @@\n-{first_line}\n+import os\n+{first_line}\n"
        adjusted = []
        for h in hunks:
            m = re.search(r"@@ -(\d+),\d+ \+(\d+),\d+ @@", h)
            if m and int(m.group(1)) > 1:
                new_line = int(m.group(2)) + 1
                h = re.sub(r"\+(\d+),(\d+) @@", f"+{new_line},\\2 @@", h, count=1)
            adjusted.append(h)
        hunks = [import_hunk] + adjusted
    return header + "".join(hunks)
