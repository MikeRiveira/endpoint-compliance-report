from pathlib import Path

from endpointcheck.cli import main

SAMPLES = sorted(str(p) for p in (Path(__file__).parent.parent / "samples").glob("*.csv"))


def test_report_from_samples(tmp_path, capsys):
    code = main([*SAMPLES, "--as-of", "2026-11-28", "--csv", str(tmp_path / "r.csv"), "--html", str(tmp_path / "r.html"),
                 "--json", str(tmp_path / "r.json")])
    out = capsys.readouterr().out
    assert code == 1
    assert out.startswith("14 device(s), 4 fully compliant (29%)")
    assert "MK-KIOSK-01  [FAIL]" in out and "Windows 10 support ended 2025-10-14" in out
    assert "HP-SALES-01" not in out  # healthy devices are hidden unless --all
    assert (tmp_path / "r.csv").read_text().count("\n") == 15
    assert "Endpoint compliance report" in (tmp_path / "r.html").read_text()


def test_fail_on_never_and_all(capsys):
    assert main([*SAMPLES, "--as-of", "2026-11-28", "--fail-on", "never", "--all"]) == 0
    assert "HP-SALES-01" in capsys.readouterr().out


def test_show_mapping(capsys):
    assert main([SAMPLES[0], "--show-mapping"]) == 0
    assert "last_seen" in capsys.readouterr().out


def test_bad_file(tmp_path, capsys):
    bad = tmp_path / "bad.csv"
    bad.write_text("Serial\n1\n")
    assert main([str(bad)]) == 2
    assert "no device name column" in capsys.readouterr().err
