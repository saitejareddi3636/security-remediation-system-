import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from pr_automation.github_client import apply_patch, run_remediation_pr

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "sample_repo")


def test_apply_patch():
    with tempfile.TemporaryDirectory() as tmp:
        import shutil

        shutil.copytree(FIXTURE_PATH, Path(tmp) / "repo", dirs_exist_ok=True)
        repo = Path(tmp) / "repo"
        (repo / "config.py").write_text("DEBUG = True\n")
        patch_text = """--- a/config.py
+++ b/config.py
@@ -1,1 +1,1 @@
-DEBUG = True
+DEBUG = False
"""
        ok = apply_patch(str(repo), patch_text)
        assert ok
        assert "DEBUG = False" in (repo / "config.py").read_text()


def test_run_remediation_pr_dry_run():
    import shutil

    tmp = Path(__file__).parent / "tmp_pr_test"
    tmp.mkdir(exist_ok=True)
    try:
        repo_path = str(tmp / "repo")
        if Path(repo_path).exists():
            shutil.rmtree(repo_path)
        shutil.copytree(FIXTURE_PATH, repo_path, dirs_exist_ok=True)
        (Path(repo_path) / "config.py").write_text("DEBUG = True\n")
        subprocess.run(["git", "init"], cwd=repo_path, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@t.com"], cwd=repo_path, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_path, capture_output=True)
        subprocess.run(["git", "add", "-A"], cwd=repo_path, capture_output=True)
        cr = subprocess.run(["git", "commit", "-m", "init"], cwd=repo_path, capture_output=True)
        if cr.returncode != 0:
            raise RuntimeError(f"git commit failed: {cr.stderr.decode()}")
        with patch("pr_automation.github_client.clone_repo") as mock_clone:
            mock_clone.return_value = repo_path
            result = run_remediation_pr(
                repo_url="https://github.com/test/repo",
                ref="main",
                scan_id="scan-123",
                vuln_id="vuln-456",
                rule_id="debug_true",
                patch_text="""--- a/config.py
+++ b/config.py
@@ -1,1 +1,1 @@
-DEBUG = True
+DEBUG = False
""",
                notes="Fix DEBUG",
                dry_run=True,
            )
        assert result["status"] == "dry_run"
        assert "dry-run://pr/" in (result.get("pr_url") or "")
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
