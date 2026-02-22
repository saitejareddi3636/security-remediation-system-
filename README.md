# Security Remediation System

A simple security scanner that finds common issues in Python repos (eval/exec, weak hashing, DEBUG=True, hardcoded AWS keys) and can auto-fix some of them via GitHub PRs.

## What it does

- Scans a repo for security issues using regex rules
- Generates patches to fix md5, DEBUG=True, and AWS keys
- Opens PRs (or dry-run mode for local dev)
- Stores scans and vulnerabilities in Postgres

## Tech stack

- Python 3.11
- FastAPI
- SQLAlchemy + PostgreSQL
- PyGithub for PR creation

## How to run locally

1. Copy `.env.example` to `.env` and fill in `DATABASE_URL` (and `GITHUB_TOKEN` if you want real PRs)
2. Start Postgres and API:
   ```
   docker compose up -d
   ```
3. API runs at http://localhost:8000

Or run without Docker:
```
createdb remediation
export DATABASE_URL=postgresql://postgres:postgres@localhost:5432/remediation
pip install -e ".[dev]"
uvicorn api.main:app --reload
```

## Env vars

| Var | Description |
|-----|-------------|
| DATABASE_URL | Postgres connection string |
| GITHUB_TOKEN | For creating PRs (optional, use dry_run without it) |
| GITHUB_USERNAME | Optional |
| LOCAL_FIXTURE_PATH | Path to local repo for scanning instead of cloning |

## Example API calls

```bash
# Health check
curl http://localhost:8000/health

# Start a scan (use LOCAL_FIXTURE_PATH for local fixture)
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"repo_url": "https://github.com/you/repo", "ref": "main", "dry_run": true}'

# List scans
curl http://localhost:8000/scans

# Get scan details
curl http://localhost:8000/scans/{scan_id}

# Remediate a vulnerability
curl -X POST http://localhost:8000/remediate/{vuln_id} \
  -H "Content-Type: application/json" \
  -d '{"dry_run": true}'
```

## Run tests

```bash
pip install -e ".[dev]"
pytest
```

## Run ruff

```bash
ruff check .
ruff format .
```

## Notes and limitations

- Scanner uses regex, not full AST. May have false positives/negatives.
- eval/exec are never auto-fixed, only flagged for manual review.
- Dry run mode clones and applies patches locally but does not push or open PRs.
- Lambda handlers are provided but need deployment separately.

## Future improvements

- More detection rules
- Proper AST-based Python analysis
- Queue (Redis/SQS) for production job running
- Web UI for scan results
