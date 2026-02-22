import os
import subprocess
import tempfile
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
GITHUB_USERNAME = os.getenv("GITHUB_USERNAME", "")


def clone_repo(repo_url: str, ref: str) -> str:
    tmp = tempfile.mkdtemp(prefix="pr_")
    auth_url = repo_url
    if GITHUB_TOKEN and "github.com" in repo_url:
        auth_url = repo_url.replace("https://", f"https://{GITHUB_TOKEN}@").replace(
            "http://", f"http://{GITHUB_TOKEN}@"
        )
    subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", ref, auth_url, tmp],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "config", "user.email", "bot@local"], cwd=tmp, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Security Bot"], cwd=tmp, capture_output=True)
    return tmp


def apply_patch(repo_path: str, patch_text: str) -> bool:
    patch_file = Path(repo_path) / "fix.patch"
    patch_file.write_text(patch_text)
    result = subprocess.run(
        ["git", "apply", "--check", "fix.patch"], cwd=repo_path, capture_output=True
    )
    if result.returncode != 0:
        return False
    subprocess.run(["git", "apply", "fix.patch"], cwd=repo_path, capture_output=True, check=True)
    patch_file.unlink()
    return True


def create_branch_commit_push(repo_path: str, branch: str, commit_msg: str, dry_run: bool) -> bool:
    subprocess.run(
        ["git", "checkout", "-b", branch], cwd=repo_path, capture_output=True, check=True
    )
    subprocess.run(["git", "add", "-A"], cwd=repo_path, capture_output=True, check=True)
    subprocess.run(
        ["git", "commit", "-m", commit_msg], cwd=repo_path, capture_output=True, check=True
    )
    if dry_run:
        return True
    auth_url = None
    remote = subprocess.run(
        ["git", "remote", "get-url", "origin"], cwd=repo_path, capture_output=True, text=True
    )
    if remote.returncode == 0 and GITHUB_TOKEN and "github.com" in remote.stdout:
        auth_url = remote.stdout.strip().replace("https://", f"https://{GITHUB_TOKEN}@")
        subprocess.run(
            ["git", "remote", "set-url", "origin", auth_url], cwd=repo_path, capture_output=True
        )
    result = subprocess.run(
        ["git", "push", "-u", "origin", branch], cwd=repo_path, capture_output=True
    )
    return result.returncode == 0


def create_pull_request(
    repo_url: str, branch: str, base_ref: str, title: str, body: str, dry_run: bool
) -> str | None:
    if dry_run:
        return f"dry-run://pr/{branch}"
    try:
        from github import Github

        g = Github(GITHUB_TOKEN)
        owner_repo = repo_url.rstrip("/").split("github.com/")[-1].replace(".git", "")
        repo = g.get_repo(owner_repo)
        pr = repo.create_pull(title=title, body=body, head=branch, base=base_ref)
        return pr.html_url
    except Exception:
        return None


def run_remediation_pr(
    repo_url: str,
    ref: str,
    scan_id: str,
    vuln_id: str,
    rule_id: str,
    patch_text: str,
    notes: str,
    dry_run: bool,
) -> dict:
    branch = f"auto-fix/{scan_id}/{vuln_id}"[:255]
    commit_msg = f"chore(security): auto fix {rule_id}"
    title = f"Security fix: {rule_id}"
    body = notes
    repo_path = clone_repo(repo_url, ref)
    try:
        if not apply_patch(repo_path, patch_text):
            return {"pr_url": None, "status": "failed", "error": "Patch apply failed"}
        if not create_branch_commit_push(repo_path, branch, commit_msg, dry_run):
            return {"pr_url": None, "status": "failed", "error": "Push failed"}
        pr_url = create_pull_request(repo_url, branch, ref, title, body, dry_run)
        status = "dry_run" if dry_run else ("open" if pr_url else "failed")
        return {"pr_url": pr_url or f"dry-run://pr/{scan_id}/{vuln_id}", "status": status}
    finally:
        import shutil

        shutil.rmtree(repo_path, ignore_errors=True)
