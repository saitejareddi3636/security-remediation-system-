def handler(event: dict, context: object) -> dict:
    scan_id = event.get("scan_id")
    if not scan_id:
        return {"status": "error", "message": "scan_id required"}
    from api.job_runner import _run_scan_sync

    _run_scan_sync(scan_id)
    return {"status": "ok", "scan_id": scan_id}
