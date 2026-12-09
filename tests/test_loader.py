from datetime import datetime, timezone
from pathlib import Path

import pytest

from endpointcheck.fields import detect
from endpointcheck.loader import load, parse_bool, parse_date, parse_int

NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.mark.parametrize("headers, field, column", [
    (["Display Name", "Last Contact"], "last_seen", "Last Contact"),
    (["Machine Name", "Last Seen"], "last_seen", "Last Seen"),
    (["Device name", "Last check-in"], "last_seen", "Last check-in"),
    (["Hostname", "LastSyncDateTime"], "last_seen", "LastSyncDateTime"),
    (["Computer Name", "Missing Updates"], "pending_patches", "Missing Updates"),
    (["Agent Name", "BitLocker Status"], "encryption", "BitLocker Status"),
    (["Name", "Device Name"], "hostname", "Device Name"),
])
def test_detects_common_column_names(headers, field, column):
    assert detect(headers)[field] == column


def test_manual_mapping_wins_and_is_checked():
    assert detect(["PC", "Ping"], {"hostname": "PC", "last_seen": "ping"}) == {"hostname": "PC", "last_seen": "Ping"}
    with pytest.raises(ValueError, match="not in the export"):
        detect(["PC"], {"last_seen": "Ping"})
    with pytest.raises(ValueError, match="unknown field"):
        detect(["PC"], {"color": "PC"})


@pytest.mark.parametrize("value, expected", [
    ("2026-11-27T21:10:00Z", datetime(2026, 11, 27, 21, 10, tzinfo=timezone.utc)),
    ("11/28/2026 8:02 AM", datetime(2026, 11, 28, 8, 2, tzinfo=timezone.utc)),
    ("2026-11-28 08:14", datetime(2026, 11, 28, 8, 14, tzinfo=timezone.utc)),
    ("1795849200", datetime(2026, 11, 28, 7, 0, tzinfo=timezone.utc)),
    ("1795849200000", datetime(2026, 11, 28, 7, 0, tzinfo=timezone.utc)),
    ("3 days ago", datetime(2026, 11, 25, 12, tzinfo=timezone.utc)),
    ("Online", NOW),
    ("Never", None),
    ("garbage", None),
])
def test_parse_date(value, expected):
    assert parse_date(value, NOW) == expected


@pytest.mark.parametrize("value, expected", [
    ("Fully Encrypted", True), ("Fully Decrypted", False), ("Yes", True), ("No", False),
    ("Enabled", True), ("Disabled", False), ("Up to date", True), ("Out of date", False),
    ("Not encrypted", False), ("Protection On", True), ("Unknown", None), ("", None),
])
def test_parse_bool(value, expected):
    assert parse_bool(value) is expected


def test_parse_int():
    assert parse_int("1,204") == 1204
    assert parse_int("3 updates") == 3
    assert parse_int("") is None


def test_loads_every_sample():
    for path in SAMPLES.glob("*.csv"):
        devices, mapping = load(path, NOW)
        assert devices and "hostname" in mapping and "last_seen" in mapping


def test_single_antivirus_column_holding_a_status(tmp_path):
    export = tmp_path / "x.csv"
    export.write_text("Computer,Antivirus\nPC1,Disabled\nPC2,Sophos Intercept X\n")
    pc1, pc2 = load(export, NOW)[0]
    assert pc1.av_status is False and pc1.av_product == ""
    assert pc2.av_status is None and pc2.av_product == "Sophos Intercept X"


def test_json_export(tmp_path):
    export = tmp_path / "x.json"
    export.write_text('{"devices": [{"hostname": "PC1", "lastSeen": "2026-11-20", "encrypted": true}]}')
    (pc,), mapping = load(export, NOW)
    assert mapping["last_seen"] == "lastSeen"
    assert pc.encryption is True


def test_semicolon_csv_and_missing_hostname(tmp_path):
    export = tmp_path / "x.csv"
    export.write_text("Device;OS\nPC1;Windows 11\n;Windows 11\n")
    assert [d.hostname for d in load(export, NOW)[0]] == ["PC1"]
    bad = tmp_path / "bad.csv"
    bad.write_text("Serial,OS\n123,Windows 11\n")
    with pytest.raises(ValueError, match="no device name column"):
        load(bad, NOW)


def test_extra_cells_in_a_row_are_ignored(tmp_path):
    from datetime import datetime, timezone
    from endpointcheck.loader import load
    export = tmp_path / "extra.csv"
    export.write_text("Device Name,Site\nPC1,A,extra\nPC2,B\n")
    devices, _ = load(export, datetime.now(timezone.utc))
    assert [d.hostname for d in devices] == ["PC1", "PC2"]


def test_json_rows_that_are_not_objects_are_skipped(tmp_path):
    from datetime import datetime, timezone
    import pytest
    from endpointcheck.loader import load
    export = tmp_path / "mixed.json"
    export.write_text('[1, {"hostname": "PC1"}]')
    devices, _ = load(export, datetime.now(timezone.utc))
    assert [d.hostname for d in devices] == ["PC1"]
    (tmp_path / "bad.json").write_text("42")
    with pytest.raises(ValueError):
        load(tmp_path / "bad.json", datetime.now(timezone.utc))


def test_words_starting_with_no_are_not_negative():
    from endpointcheck.loader import parse_bool
    assert parse_bool("Normal") is None
    assert parse_bool("Not encrypted") is False
    assert parse_bool("Unprotected") is False
    assert parse_bool("No") is False
    assert parse_bool("Protection On") is True
