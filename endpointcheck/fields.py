"""Map the columns of any RMM or MDM export onto one set of fields.

Every RMM names its columns differently ("Last Contact", "Last Seen", "Last check-in"...), so each
field has a list of common header names. Headers are compared after lowercasing and dropping
everything except letters and digits, so "Last Check-In" matches "lastcheckin". Anything not
covered can be mapped by hand with --map field=Column.
"""

from __future__ import annotations

import re

FIELDS: dict[str, list[str]] = {
    "hostname": ["hostname", "host name", "device name", "devicename", "computer name", "computer",
                 "machine name", "machine", "system name", "agent name", "endpoint name", "endpoint",
                 "display name", "device", "name"],
    "site": ["site", "site name", "location", "location name", "organization", "organization name",
             "client", "client name", "customer", "customer name", "company", "folder", "group",
             "device group", "store", "category", "device category"],
    "os": ["os", "os name", "operating system", "operating system name", "os type", "platform"],
    "os_version": ["os version", "os build", "build", "build number", "os build number",
                   "operating system version", "version", "os release", "release"],
    "last_seen": ["last seen", "last seen online", "last contact", "last check in", "last checkin",
                  "last online", "last heartbeat", "last response", "last sync", "last sync date time",
                  "last update", "last communication", "last connected", "last reported"],
    "pending_patches": ["pending patches", "missing patches", "pending updates", "missing updates",
                        "available updates", "patches pending", "os patches pending",
                        "approved patches pending", "patches missing", "updates pending"],
    "failed_patches": ["failed patches", "failed updates", "patches failed", "updates failed",
                       "patch failures"],
    "last_patched": ["last patched", "last patch date", "last patch install", "last patch installed",
                     "last update installed", "last windows update", "patches last installed",
                     "last patch", "last os patch"],
    "av_product": ["antivirus", "antivirus product", "antivirus name", "av", "av product", "av name",
                   "security product", "endpoint protection", "edr", "threat protection"],
    "av_status": ["antivirus status", "antivirus state", "av status", "av state", "protection status",
                  "antivirus enabled", "av enabled", "real time protection", "realtime protection",
                  "defender status", "edr status", "threat protection status"],
    "encryption": ["encrypted", "encryption", "encryption status", "disk encryption",
                   "disk encryption status", "bitlocker", "bitlocker status", "filevault",
                   "filevault status", "drive encryption", "is encrypted", "storage encrypted"],
    "reboot_pending": ["reboot pending", "pending reboot", "needs reboot", "reboot required",
                       "restart required", "restart pending"],
    "user": ["last user", "last logged in user", "last logged on user", "logged in user",
             "current user", "primary user", "primary user upn", "user", "username", "assigned user"],
    "device_type": ["device type", "type", "role", "node class", "node role", "chassis type",
                    "form factor", "device class", "machine type"],
}

DESCRIPTIONS = {
    "hostname": "Device name",
    "site": "Store, site or customer",
    "os": "Operating system",
    "os_version": "OS version or build",
    "last_seen": "Last time the agent checked in",
    "pending_patches": "Number of missing updates",
    "failed_patches": "Number of failed updates",
    "last_patched": "Date updates last installed",
    "av_product": "Antivirus or EDR product",
    "av_status": "Antivirus or EDR status",
    "encryption": "Disk encryption (BitLocker, FileVault)",
    "reboot_pending": "Waiting for a reboot",
    "user": "Last or primary user",
    "device_type": "Workstation, laptop or server",
}


def norm(header: str) -> str:
    return re.sub(r"[^a-z0-9]", "", header.lower())


def detect(headers: list[str], overrides: dict[str, str] | None = None) -> dict[str, str]:
    """field -> actual column header. Overrides win, then the earliest alias in each list, so
    'device name' beats a generic 'name' column when both exist."""
    by_norm = {norm(h): h for h in headers}
    mapping: dict[str, str] = {}
    used: set[str] = set()
    for field, column in (overrides or {}).items():
        if field not in FIELDS:
            raise ValueError(f"unknown field '{field}' (choose from: {', '.join(FIELDS)})")
        if column not in headers and norm(column) not in by_norm:
            raise ValueError(f"column '{column}' for {field} is not in the export")
        mapping[field] = column if column in headers else by_norm[norm(column)]
        used.add(mapping[field])
    for field, aliases in FIELDS.items():
        if field in mapping:
            continue
        for alias in aliases:
            header = by_norm.get(norm(alias))
            if header and header not in used:
                mapping[field] = header
                used.add(header)
                break
    return mapping
