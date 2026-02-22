import asyncio
import os
from concurrent.futures import ThreadPoolExecutor

from db.models import PullRequest, Scan, Vulnerability
from db.session import SessionLocal
from pr_automation.github_client import run_remediation_pr
from remediation.patcher import remediate
from scanner.checkout import cleanup_path, get_local_path
from scanner.scanner import scan_directory

_executor = ThreadPoolExecutor(max_workers=4)
LOCAL_FIXTURE = os.getenv("LOCAL_FIXTURE_PATH")


def _run_scan_sync(scan_id: str) -> None:
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan or scan.status != "queued":
            return
        scan.status = "running"
        db.commit()
        path = None
        try:
            path = get_local_path(LOCAL_FIXTURE, scan.repo_url, scan.ref)
            results = scan_directory(path)
            for r in results:
                vuln = Vulnerability(
                    scan_id=scan.id,
                    rule_id=r["rule_id"],
                    severity=r["severity"],
                    file_path=r["file_path"],
                    line_start=r["line_start"],
                    line_end=r["line_end"],
                    message=r["message"],
                    status="new",
                )
                db.add(vuln)
            scan.status = "done"
        except Exception as e:
            scan.status = "failed"
            scan.error = str(e)
        finally:
            if path:
                cleanup_path(path)
        db.commit()
    finally:
        db.close()


def run_remediation_sync(vuln_id: str, dry_run: bool) -> dict | None:
    db = SessionLocal()
    try:
        vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
        if not vuln:
            return None
        scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
        if not scan:
            return None
        path = get_local_path(LOCAL_FIXTURE, scan.repo_url, scan.ref)
        try:
            result = remediate(
                {
                    "rule_id": vuln.rule_id,
                    "file_path": vuln.file_path,
                    "line_start": vuln.line_start,
                    "line_end": vuln.line_end,
                },
                path,
            )
            if result["remediation_result"] == "patched" and result.get("patch"):
                pr_result = run_remediation_pr(
                    scan.repo_url,
                    scan.ref,
                    str(scan.id),
                    vuln_id,
                    vuln.rule_id,
                    result["patch"],
                    result["notes"],
                    dry_run,
                )
                pr = PullRequest(
                    vuln_id=vuln.id,
                    repo_url=scan.repo_url,
                    branch=f"auto-fix/{scan.id}/{vuln_id}"[:255],
                    pr_url=pr_result.get("pr_url"),
                    status=pr_result.get("status", "open"),
                )
                db.add(pr)
                vuln.status = "remediated"
                db.commit()
                db.refresh(pr)
                return {
                    "remediation_result": result["remediation_result"],
                    "patch": result.get("patch"),
                    "notes": result["notes"],
                    "pr_url": pr.pr_url,
                    "pr_status": pr.status,
                }
            elif result["remediation_result"] == "manual_review":
                vuln.status = "manual_review"
                db.commit()
                return {
                    "remediation_result": "manual_review",
                    "patch": None,
                    "notes": result["notes"],
                }
            db.commit()
            return {
                "remediation_result": result["remediation_result"],
                "patch": result.get("patch"),
                "notes": result["notes"],
            }
        finally:
            cleanup_path(path)
    finally:
        db.close()
    return None


async def run_scan(scan_id: str) -> None:
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(_executor, _run_scan_sync, scan_id)


async def run_remediation_async(vuln_id: str, dry_run: bool = True) -> dict | None:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, run_remediation_sync, vuln_id, dry_run)
