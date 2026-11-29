from datetime import datetime, timedelta, timezone

import pytest

from endpointcheck.checks import FAIL, PASS, WARN, Settings, check_all, check_device, os_support
from endpointcheck.loader import Device
from endpointcheck.report import site_summary, to_csv, to_html, to_json

NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
ALL = {"last_seen", "pending_patches", "failed_patches", "last_patched", "av_product", "av_status", "encryption"}


def dev(**kw):
    base = dict(hostname="PC1", source="t.csv", site="Harbor Point", os="Windows 11 Pro", os_version="10.0.26200",
                last_seen=NOW - timedelta(days=1), pending_patches=0, failed_patches=0,
                last_patched=NOW - timedelta(days=10), av_product="Defender", av_status=True, encryption=True,
                present=set(ALL))
    base.update(kw)
    return Device(**base)


def statuses(device, settings=None):
    return {f.check: f.status for f in check_device(device, NOW, settings or Settings()).findings}


def test_healthy_device_passes():
    result = check_device(dev(), NOW, Settings())
    assert result.status == PASS and not result.problems


@pytest.mark.parametrize("os_name, version, product, ends", [
    ("Windows 11 Pro", "10.0.26200", "Windows 11 25H2", "2027-10-12"),
    ("Windows 11 Pro", "10.0.26100.2314", "Windows 11 24H2", "2026-10-13"),
    ("Windows 11 Professional", "23H2", "Windows 11 23H2", "2025-11-11"),
    ("Windows 10 Pro", "22H2", "Windows 10", "2025-10-14"),
    ("Microsoft Windows", "10.0.19045", "Windows 10", "2025-10-14"),
    ("Windows Server 2019 Standard", "", "Windows Server 2019", "2029-01-09"),
    ("Windows 7 Professional", "", "Windows 7", "2020-01-14"),
    ("macOS", "13.7.8", "macOS 13", "unsupported"),
    ("macOS", "26.1", "macOS 26", "supported"),
])
def test_os_support(os_name, version, product, ends):
    assert os_support(dev(os=os_name, os_version=version)) == (product, ends)


def test_os_support_unknown():
    assert os_support(dev(os="Ubuntu", os_version="24.04")) is None
    assert "OS support" not in statuses(dev(os="Ubuntu", os_version="24.04"))


def test_os_end_of_life_levels():
    assert statuses(dev(os_version="10.0.26100"))["OS support"] == FAIL
    assert statuses(dev(os="Windows Server 2016", os_version=""))["OS support"] == WARN  # ends in 45 days
    assert statuses(dev(os="Windows 10 Pro", os_version="22H2"))["OS support"] == FAIL
    assert statuses(dev(os="Windows 10 Pro", os_version="22H2"), Settings(windows10_esu=True))["OS support"] == WARN


def test_offline_and_never_seen():
    assert statuses(dev(last_seen=NOW - timedelta(days=45)))["Check-in"] == WARN
    assert statuses(dev(last_seen=None))["Check-in"] == WARN
    assert statuses(dev(last_seen=NOW - timedelta(days=45)), Settings(offline_days=60))["Check-in"] == PASS


def test_patches():
    assert statuses(dev(failed_patches=1))["Patches"] == FAIL
    assert statuses(dev(last_patched=NOW - timedelta(days=60)))["Patches"] == FAIL
    assert statuses(dev(pending_patches=4))["Patches"] == WARN
    assert statuses(dev(pending_patches=4), Settings(max_pending=5))["Patches"] == PASS
    result = check_device(dev(failed_patches=1, pending_patches=2), NOW, Settings())
    assert result.problems[0].detail == "1 failed update(s); 2 update(s) waiting"


def test_antivirus():
    assert statuses(dev(av_status=False))["Antivirus"] == FAIL
    assert statuses(dev(av_product="None", av_status=None))["Antivirus"] == FAIL
    assert statuses(dev(av_product="", av_status=True))["Antivirus"] == PASS


def test_encryption_is_softer_on_servers():
    assert statuses(dev(encryption=False))["Encryption"] == FAIL
    assert statuses(dev(encryption=False, os="Windows Server 2022", os_version=""))["Encryption"] == WARN
    assert statuses(dev(encryption=None))["Encryption"] == WARN


def test_only_checks_columns_the_export_has():
    device = dev(present={"last_seen"}, encryption=None, av_status=None, av_product=None)
    assert set(statuses(device)) == {"Check-in", "OS support"}


def test_reboot_pending():
    assert statuses(dev(reboot_pending=True))["Reboot"] == WARN


def test_sorting_and_site_summary():
    results = check_all([dev(hostname="OK1"), dev(hostname="BAD", av_status=False), dev(hostname="MEH", pending_patches=2),
                         dev(hostname="OK2", site="Seaview")], NOW)
    assert [r.device.hostname for r in results] == ["BAD", "MEH", "OK1", "OK2"]
    harbor, seaview = site_summary(results)
    assert harbor == {"site": "Harbor Point", "devices": 3, "compliant": 1, "percent": 33, "fail": 1, "warn": 1,
                      "Check-in": 0, "Patches": 1, "Antivirus": 1, "Encryption": 0, "OS support": 0, "Reboot": 0}
    assert seaview["percent"] == 100


def test_outputs_escape_and_include_everything():
    results = check_all([dev(hostname="<script>x</script>", av_status=False), dev(hostname="OK1")], NOW)
    page = to_html(results, NOW)
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page
    assert to_csv(results).splitlines()[0] == "hostname,site,status,os,user,last_seen,issues,source"
    assert '"status": "FAIL"' in to_json(results)
