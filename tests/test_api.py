import os

os.environ["DATABASE_URL"] = "sqlite:///./test_api.db"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from api.main import app
from db.models import Base

TEST_DB = "sqlite:///./test_api.db"


@pytest.fixture
def client():
    if os.path.exists("test_api.db"):
        os.remove("test_api.db")
    engine = create_engine(TEST_DB, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def override_get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    from db.session import get_db

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_health(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_create_scan(client: TestClient):
    from unittest.mock import patch

    with patch("api.routes.run_scan"), patch("asyncio.create_task"):
        r = client.post(
            "/scan",
            json={"repo_url": "https://github.com/test/repo", "ref": "main", "dry_run": True},
        )
    assert r.status_code == 200
    data = r.json()
    assert "scan_id" in data
    assert data["status"] == "queued"


def test_list_scans(client: TestClient):
    r = client.get("/scans")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_get_scan_not_found(client: TestClient):
    r = client.get("/scans/00000000-0000-0000-0000-000000000000")
    assert r.status_code == 404
