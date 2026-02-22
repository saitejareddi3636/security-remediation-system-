def handler(event: dict, context: object) -> dict:
    vuln_id = event.get("vuln_id")
    dry_run = event.get("dry_run", True)
    if not vuln_id:
        return {"status": "error", "message": "vuln_id required"}
    from api.job_runner import run_remediation_sync

    result = run_remediation_sync(vuln_id, dry_run)
    return {"status": "ok", "result": result}
