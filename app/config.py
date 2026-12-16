"""Runtime settings, all overridable through environment variables."""

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    model_path: str = os.getenv("LAYA_MODEL_PATH", str(ROOT / "models" / "laya"))
    laya_enabled: bool = _env_bool("LAYA_ENABLED", True)
    device: str | None = os.getenv("LAYA_DEVICE") or None
    # Answers below this calibrated confidence go to the human review queue.
    review_threshold: float = float(os.getenv("LAYA_REVIEW_THRESHOLD", "0.55"))
    classify_batch: int = int(os.getenv("LAYA_BATCH", "8"))

    db_path: str = os.getenv("LOGOPS_DB", str(ROOT / "data" / "logops.db"))
    max_events: int = int(os.getenv("LOGOPS_MAX_EVENTS", "200000"))
    flush_ms: int = int(os.getenv("LOGOPS_FLUSH_MS", "250"))

    # One UDP syslog port per source, so the source never has to be guessed.
    syslog_ports: dict = field(default_factory=lambda: {
        "haproxy": int(os.getenv("SYSLOG_HAPROXY_PORT", "5514")),
        "juniper": int(os.getenv("SYSLOG_JUNIPER_PORT", "5515")),
        "vmanage": int(os.getenv("SYSLOG_VMANAGE_PORT", "5516")),
        "vco": int(os.getenv("SYSLOG_VCO_PORT", "5517")),
    })
    syslog_enabled: bool = _env_bool("SYSLOG_ENABLED", True)

    simulator_autostart: bool = _env_bool("SIMULATOR_AUTOSTART", True)
    simulator_rate: float = float(os.getenv("SIMULATOR_RATE", "5"))  # events/s per source

    # When set, every request needs it: ?key= once in the browser (kept as a cookie),
    # or the X-API-Key header for devices posting to /ingest. Use it on any public URL.
    access_key: str = os.getenv("LOGOPS_ACCESS_KEY", "")


SOURCES = ("vco", "vmanage", "haproxy", "juniper")
settings = Settings()
