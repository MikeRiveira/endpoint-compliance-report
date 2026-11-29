"""Compliance rules applied to each device."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .loader import Device

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
SEVERITY = {PASS: 0, WARN: 1, FAIL: 2}

LIFECYCLE = tomllib.loads((Path(__file__).parent / "lifecycle.toml").read_text(encoding="utf-8"))


@dataclass
class Settings:
    offline_days: int = 30
    patch_days: int = 35
    max_pending: int = 0
    eol_warn_days: int = 180
    windows10_esu: bool = False
    require_encryption_on_servers: bool = False


@dataclass
class Finding:
    check: str
    status: str
    detail: str


@dataclass
class Result:
    device: Device
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> str:
        return max((f.status for f in self.findings), key=SEVERITY.get, default=PASS)

    @property
    def problems(self) -> list[Finding]:
        return [f for f in self.findings if f.status != PASS]


def _d(value: str) -> date:
    return date.fromisoformat(value)


def is_server(device: Device) -> bool:
    return bool(re.search(r"server", f"{device.device_type} {device.os}", re.I))


def os_support(device: Device) -> tuple[str, str] | None:
    """(product name, end-of-support date) for the device's OS, or None when unknown."""
    text = f"{device.os} {device.os_version}"
    lower = text.lower()
    if "windows" in lower or re.search(r"\bwin\s?\d", lower):
        m = re.search(r"server\s*(\d{4})", lower)
        if m:
            year = m.group(1)
            ends = LIFECYCLE["windows_server"].get(year)
            return (f"Windows Server {year}", ends) if ends else None
        build = re.search(r"\b(?:10\.0\.)?(\d{5})(?:\.\d+)?\b", text)
        build_no = int(build.group(1)) if build else None
        if "windows 11" in lower or "win11" in lower or (build_no and build_no >= 22000):
            for release, info in sorted(LIFECYCLE["windows11"].items(), key=lambda kv: -kv[1]["build"]):
                if release.lower() in lower or (build_no and build_no >= info["build"]):
                    return f"Windows 11 {release}", info["ends"]
            return None
        for version in ("8.1", "10", "7"):
            if re.search(rf"windows\s*{re.escape(version)}\b", lower) or (version == "10" and build_no and 10240 <= build_no < 22000):
                return f"Windows {version}", LIFECYCLE["windows"][version]
        return None
    if "mac" in lower or "os x" in lower:
        m = re.search(r"\b(1[0-9]|2[0-9])(?:\.\d+)*\b", device.os_version or device.os)
        if m:
            major = int(m.group(1))
            if major < LIFECYCLE["macos"]["min_supported"]:
                return f"macOS {major}", "unsupported"
            return f"macOS {major}", "supported"
    return None


def check_device(device: Device, now: datetime, settings: Settings) -> Result:
    result = Result(device)

    def add(check: str, status: str, detail: str) -> None:
        result.findings.append(Finding(check, status, detail))

    today = now.date()

    if "last_seen" in device.present:
        if device.last_seen is None:
            add("Check-in", WARN, "never checked in, or the date is missing")
        else:
            days = (now - device.last_seen).days
            if days >= settings.offline_days:
                add("Check-in", WARN, f"offline for {days} days (stale agent, or a device to retire)")
            else:
                add("Check-in", PASS, f"seen {days} day(s) ago")

    patch_problems = []
    if device.failed_patches:
        patch_problems.append((FAIL, f"{device.failed_patches} failed update(s)"))
    if device.last_patched is not None and (now - device.last_patched).days > settings.patch_days:
        patch_problems.append((FAIL, f"no updates installed for {(now - device.last_patched).days} days"))
    if device.pending_patches is not None and device.pending_patches > settings.max_pending:
        patch_problems.append((WARN, f"{device.pending_patches} update(s) waiting"))
    if patch_problems:
        worst = max((s for s, _ in patch_problems), key=SEVERITY.get)
        add("Patches", worst, "; ".join(d for _, d in patch_problems))
    elif {"pending_patches", "failed_patches", "last_patched"} & device.present:
        add("Patches", PASS, "up to date")

    if "av_status" in device.present or "av_product" in device.present:
        product = (device.av_product or "").strip()
        if "av_product" in device.present and product.lower() in {"", "none", "n/a", "not installed", "-"} \
                and device.av_status is not True:
            add("Antivirus", FAIL, "no antivirus or EDR reported")
        elif device.av_status is False:
            add("Antivirus", FAIL, f"{product or 'antivirus'} is disabled or out of date")
        else:
            add("Antivirus", PASS, product or "protected")

    if "encryption" in device.present:
        if device.encryption is False:
            server = is_server(device)
            status = FAIL if not server or settings.require_encryption_on_servers else WARN
            add("Encryption", status, "disk is not encrypted" + (" (server)" if server else ""))
        elif device.encryption is None:
            add("Encryption", WARN, "encryption status unknown")
        else:
            add("Encryption", PASS, "encrypted")

    support = os_support(device)
    if support:
        name, ends = support
        if ends == "unsupported":
            add("OS support", FAIL, f"{name} no longer gets security updates")
        elif ends == "supported":
            add("OS support", PASS, name)
        else:
            end = _d(ends)
            left = (end - today).days
            if name == "Windows 10" and left < 0 and settings.windows10_esu:
                add("OS support", WARN, "Windows 10: relies on paid Extended Security Updates; plan the upgrade")
            elif left < 0:
                add("OS support", FAIL, f"{name} support ended {end.isoformat()}")
            elif left <= settings.eol_warn_days:
                add("OS support", WARN, f"{name} support ends {end.isoformat()} ({left} days)")
            else:
                add("OS support", PASS, f"{name} (supported until {end.isoformat()})")

    if device.reboot_pending:
        add("Reboot", WARN, "waiting for a reboot to finish updates")

    return result


def check_all(devices: list[Device], now: datetime, settings: Settings | None = None) -> list[Result]:
    settings = settings or Settings()
    results = [check_device(d, now, settings) for d in devices]
    return sorted(results, key=lambda r: (-SEVERITY[r.status], r.device.site.lower(), r.device.hostname.lower()))

