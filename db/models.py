import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    repo_url = Column(String(512), nullable=False)
    ref = Column(String(256), nullable=False, default="main")
    status = Column(String(32), nullable=False, default="queued")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    finished_at = Column(DateTime, nullable=True)
    error = Column(Text, nullable=True)
    vulnerabilities = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    rule_id = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)
    file_path = Column(String(512), nullable=False)
    line_start = Column(String(16), nullable=False)
    line_end = Column(String(16), nullable=False)
    message = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="new")
    scan = relationship("Scan", back_populates="vulnerabilities")
    pull_requests = relationship(
        "PullRequest", back_populates="vulnerability", cascade="all, delete-orphan"
    )


class PullRequest(Base):
    __tablename__ = "pull_requests"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    vuln_id = Column(String(36), ForeignKey("vulnerabilities.id"), nullable=False)
    repo_url = Column(String(512), nullable=False)
    branch = Column(String(256), nullable=False)
    pr_url = Column(String(512), nullable=True)
    status = Column(String(32), nullable=False, default="open")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    vulnerability = relationship("Vulnerability", back_populates="pull_requests")
