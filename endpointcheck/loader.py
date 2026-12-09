"""Read RMM/MDM exports (CSV or JSON) into Device records."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .fields import detect

DATE_FORMATS = [
    "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
    "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %I:%M %p", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%m/%d/%Y",
    "%d %b %Y %H:%M", "%d %b %Y", "%b %d, %Y %I:%M %p", "%b %d, %Y",
]

TRUE_WORDS = {"yes", "y", "true", "1", "on", "enabled", "active", "running", "protected", "encrypted",
              "fully encrypted", "healthy", "ok", "good", "up to date", "uptodate", "compliant", "installed",
              "required", "pending"}
FALSE_WORDS = {"no", "n", "false", "0", "off", "disabled", "inactive", "not running", "unprotected",
               "not encrypted", "unencrypted", "decrypted", "fully decrypted", "none", "not installed",
               "out of date", "outdated", "expired", "at risk", "unhealthy", "noncompliant",
               "not compliant", "not required", "missing"}


@dataclass
class Device:
    hostname: str
    source: str
    site: str = ""
    os: str = ""
    os_version: str = ""
    last_seen: datetime | None = None
    pending_patches: int | None = None
    failed_patches: int | None = None
    last_patched: datetime | None = None
    av_product: str | None = None
    av_status: bool | None = None
    encryption: bool | None = None
    reboot_pending: bool | None = None
    user: str = ""
    device_type: str = ""
    present: set[str] = field(default_factory=set)  # fields the export had a column for


def parse_date(value: str, now: datetime) -> datetime | None:
    value = (value or "").strip()
    if not value or value.lower() in {"never", "n/a", "-", "none", "unknown"}:
        return None
    if value.lower() in {"now", "online", "just now", "currently online"}:
        return now
    m = re.fullmatch(r"(\d+)\s*(minute|min|hour|hr|day|week|month)s?\s+ago", value.lower())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        days = {"minute": n / 1440, "min": n / 1440, "hour": n / 24, "hr": n / 24, "day": n,
                "week": n * 7, "month": n * 30}[unit]
        return now - timedelta(days=days)
    if re.fullmatch(r"\d{10}(\d{3})?", value):  # Unix seconds or milliseconds
        seconds = int(value) / (1000 if len(value) == 13 else 1)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    text = value.replace("Z", "+00:00") if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        parsed = None
        for fmt in DATE_FORMATS:
            try:
                parsed = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_bool(value: str) -> bool | None:
    text = re.sub(r"\s+", " ", (value or "").strip().lower().replace("_", " ").replace("-", " "))
    if not text or text in {"unknown", "n/a", "na", "-", "not available", "not reported"}:
        return None
    if text in FALSE_WORDS:
        return False
    if text in TRUE_WORDS:
        return True
    if re.search(r"\b(not|no|off|disabled|outdated|out of date|expired)\b|\bun(?!known)[a-z]|decrypt", text):
        return False
    if re.search(r"\b(encrypt|enabled|protected|on\b|up to date|active|running)", text):
        return True
    return None


def parse_int(value: str) -> int | None:
    m = re.search(r"-?\d+", (value or "").replace(",", ""))
    return int(m.group()) if m else None


def read_rows(path: Path) -> list[dict[str, str]]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):  # {"devices": [...]} or {"data": [...]}
            data = next((v for v in data.values() if isinstance(v, list)), [])
        if not isinstance(data, list):
            raise ValueError(f"{path.name}: expected a list of devices")
        return [{str(k): "" if v is None else str(v) for k, v in row.items()} for row in data if isinstance(row, dict)]
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    # Rows with more cells than the header put the extras under a None key; drop them.
    return [{k: v for k, v in row.items() if k is not None and isinstance(v, str)} for row in reader]


def load(path: Path, now: datetime, overrides: dict[str, str] | None = None) -> tuple[list[Device], dict[str, str]]:
    """Devices from one export, plus the field -> column mapping that was used."""
    rows = read_rows(path)
    headers = list(dict.fromkeys(k for row in rows[:1] for k in row))
    mapping = detect(headers, overrides)
    if "hostname" not in mapping:
        raise ValueError(f"{path.name}: no device name column found; use --map hostname=<column>")
    devices = []
    for row in rows:
        get = {f: (row.get(col) or "").strip() for f, col in mapping.items()}
        if not get["hostname"]:
            continue
        av_product = get.get("av_product")
        av_status = parse_bool(get.get("av_status", ""))
        if "av_status" not in mapping and av_product is not None:
            # A single "Antivirus" column often holds a status ("Enabled") rather than a product name.
            guess = parse_bool(av_product)
            if guess is not None:
                av_status, av_product = guess, ""
        devices.append(Device(
            hostname=get["hostname"],
            source=path.name,
            site=get.get("site", ""),
            os=get.get("os", ""),
            os_version=get.get("os_version", ""),
            last_seen=parse_date(get.get("last_seen", ""), now),
            pending_patches=parse_int(get.get("pending_patches", "")),
            failed_patches=parse_int(get.get("failed_patches", "")),
            last_patched=parse_date(get.get("last_patched", ""), now),
            av_product=av_product,
            av_status=av_status,
            encryption=parse_bool(get.get("encryption", "")),
            reboot_pending=parse_bool(get.get("reboot_pending", "")),
            user=get.get("user", ""),
            device_type=get.get("device_type", ""),
            present=set(mapping) | ({"av_status"} if av_status is not None else set()),
        ))
    return devices, mapping
