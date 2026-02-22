from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str


class ScanRequest(BaseModel):
    repo_url: str
    ref: str = "main"
    dry_run: bool = True


class ScanResponse(BaseModel):
    scan_id: str
    status: str


class RemediateRequest(BaseModel):
    dry_run: bool = True
