"""Runtime configuration, read from environment variables (see .env.example)."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = os.getenv("WAZUH_DASH_DB", "data/wazuh_dashboard.db")
    # Alerts with the same fingerprint inside this window are treated as duplicates.
    dedup_window_minutes: int = int(os.getenv("WAZUH_DASH_DEDUP_WINDOW_MIN", "60"))
    # Rule level at or above which an alert group is promoted to an incident.
    incident_min_level: int = int(os.getenv("WAZUH_DASH_INCIDENT_LEVEL", "12"))
    log_level: str = os.getenv("WAZUH_DASH_LOG_LEVEL", "INFO")


settings = Settings()


def setup_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
