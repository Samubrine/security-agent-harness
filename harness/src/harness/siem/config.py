"""Layer 1 collector configuration (YAML or JSON). See ``harness/config/siem.example.yaml``.

Secrets are never stored in this file: the ingest token and signing secret are read from the
environment variables it names (``AEGIS_INGEST_TOKEN`` / ``AEGIS_INGEST_SECRET`` by default).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

ALIAS_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"


class _Cfg(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceConfig(_Cfg):
    id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")
    type: Literal["file", "docker_logs", "docker_ps", "listen_ports"]
    host_alias: str = Field(pattern=ALIAS_PATTERN)
    format: Literal["auto", "auth", "access", "docker", "raw"] = "auto"
    path: str | None = None
    container: str | None = None
    log_alias: str | None = Field(default=None, pattern=ALIAS_PATTERN)
    log_file: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._/-]{1,128}$")
    poll_seconds: float = Field(default=1.0, gt=0, le=3600)
    start_at: Literal["beginning", "end"] = "beginning"
    initial_tail: int = Field(default=1000, ge=0, le=100_000)
    proc_root: str | None = None

    @field_validator("container")
    @classmethod
    def _container_name(cls, value: str | None) -> str | None:
        if value is not None and (not value or value.startswith("-") or len(value) > 128):
            raise ValueError("invalid container name")
        return value


class IngestConfig(_Cfg):
    url: str
    token_env: str = "AEGIS_INGEST_TOKEN"
    secret_env: str = "AEGIS_INGEST_SECRET"
    timeout_s: float = 10.0
    allow_http_loopback: bool = True
    flush_seconds: float = 2.0

    def credentials(self) -> tuple[str, str]:
        token = os.environ.get(self.token_env, "")
        secret = os.environ.get(self.secret_env, "")
        if not token or not secret:
            raise RuntimeError(
                f"ingest needs ${self.token_env} and ${self.secret_env} set in the environment")
        return token, secret


class SiemConfig(_Cfg):
    siem_source: str = Field(default="aegis-siem", min_length=1, max_length=64)
    sensor: str = "aegis-siem-collector"
    db_path: str = "siem/events.sqlite"
    rules_file: str | None = None
    queue_size: int = Field(default=10_000, ge=10)
    batch_size: int = Field(default=500, ge=1, le=10_000)
    retention_days: int = Field(default=14, ge=1)
    retention_max_events: int = Field(default=2_000_000, ge=1000)
    target_ips: dict[str, str] = Field(default_factory=dict)
    ingest: IngestConfig | None = None
    sources: list[SourceConfig] = Field(default_factory=list)

    #: Directory relative paths resolve against (the config file's own directory).
    base_dir: Path = Field(default=Path("."), exclude=True)

    def resolve(self, value: str) -> Path:
        path = Path(value).expanduser()
        return path if path.is_absolute() else (self.base_dir / path)

    @property
    def db(self) -> Path:
        return self.resolve(self.db_path)


def load_config(path: Path) -> SiemConfig:
    text = path.read_text(encoding="utf-8")
    data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    config = SiemConfig.model_validate(data or {})
    config.base_dir = path.resolve().parent
    ids = [s.id for s in config.sources]
    if len(ids) != len(set(ids)):
        raise ValueError("source ids must be unique")
    for source in config.sources:
        if source.type == "file" and not source.path:
            raise ValueError(f"source {source.id}: file sources need a path")
        if source.type == "docker_logs" and not source.container:
            raise ValueError(f"source {source.id}: docker_logs sources need a container")
    return config
