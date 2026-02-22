import asyncio

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.job_runner import run_remediation_sync, run_scan
from api.schemas import RemediateRequest, ScanRequest, ScanResponse
from db.models import PullRequest, Scan, Vulnerability
from db.session import get_db

router = APIRouter()


@router.get("/health", response_model=dict)
def health():
    return {"status": "ok"}


@router.post("/scan", response_model=ScanResponse)
def create_scan(req: ScanRequest, db: Session = Depends(get_db)):
    scan = Scan(repo_url=req.repo_url, ref=req.ref, status="queued")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    asyncio.create_task(run_scan(str(scan.id)))
    return ScanResponse(scan_id=str(scan.id), status="queued")


@router.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(Scan).order_by(Scan.created_at.desc()).limit(50).all()
    return [
        {
            "id": str(s.id),
            "repo_url": s.repo_url,
            "ref": s.ref,
            "status": s.status,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in scans
    ]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    prs = []
    for v in vulns:
        for pr in db.query(PullRequest).filter(PullRequest.vuln_id == v.id).all():
            prs.append(
                {
                    "vuln_id": str(v.id),
                    "pr_url": pr.pr_url,
                    "status": pr.status,
                    "branch": pr.branch,
                }
            )
    return {
        "id": str(scan.id),
        "repo_url": scan.repo_url,
        "ref": scan.ref,
        "status": scan.status,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "vulnerabilities": [
            {
                "id": str(v.id),
                "rule_id": v.rule_id,
                "severity": v.severity,
                "file_path": v.file_path,
                "line_start": v.line_start,
                "line_end": v.line_end,
                "message": v.message,
                "status": v.status,
            }
            for v in vulns
        ],
        "pull_requests": prs,
    }


@router.post("/remediate/{vuln_id}")
def remediate_vuln(vuln_id: str, req: RemediateRequest, db: Session = Depends(get_db)):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    result = run_remediation_sync(vuln_id, req.dry_run)
    if not result:
        raise HTTPException(status_code=500, detail="Remediation failed")
    return {"vuln_id": vuln_id, "dry_run": req.dry_run, **result}
