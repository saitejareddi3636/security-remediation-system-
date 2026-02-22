import os
import shutil
import subprocess
import tempfile


def clone_repo(repo_url: str, ref: str) -> str:
    tmp = tempfile.mkdtemp(prefix="scan_")
    subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", ref, repo_url, tmp],
        check=True,
        capture_output=True,
    )
    return tmp


def get_local_path(local_fixture_path: str | None, repo_url: str, ref: str) -> str:
    if local_fixture_path and os.path.isdir(local_fixture_path):
        return local_fixture_path
    return clone_repo(repo_url, ref)


def cleanup_path(path: str) -> None:
    if path and os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
