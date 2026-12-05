import json
import random
import uuid
from datetime import datetime, timezone
from pathlib import Path

import _defender_tvm as tvm
import _defender_xdr as dx
import _inventory as inv
import _scenario as s
import config

T0 = datetime(2026, 10, 6, 12, 0, tzinfo=timezone.utc)


def _rows(paths):
    rows = []
    for p in paths:
        with open(p) as f:
            rows += [json.loads(line) for line in f]
    return rows


def test_columns_match_vendor_sample():
    assert tvm.TVM_COLUMNS == (
        "DeviceId", "DeviceName", "OSPlatform", "OSVersion", "OSArchitecture",
        "SoftwareVendor", "SoftwareName", "SoftwareVersion", "CveId",
        "VulnerabilitySeverityLevel", "RecommendedSecurityUpdate",
        "RecommendedSecurityUpdateId", "CveTags", "CveMitigationStatus", "AadDeviceId")


def test_rows_are_flat_and_exact(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    rows = _rows(tvm.generate("stream", T0, cast, 1337, fixture=small_fixture))
    assert rows
    for r in rows:
        assert tuple(r) == tvm.TVM_COLUMNS
        assert "category" not in r and "time" not in r
        assert r["CveTags"] == "[]" and r["CveMitigationStatus"] == ""


def test_files_go_to_defender_dir_with_tvm_name(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    paths = tvm.generate("seed", T0, cast, 1337, fixture=small_fixture)
    assert len(paths) == inv.n_days()
    for p in paths:
        p = Path(p)
        # the TVM folder of the Defender XDR directory (its own datasource, demo_defender_tvm)
        assert p.parent.parent == tmp_path / config.SOURCE_DIRS["defender_xdr"] / config.DEFENDER_TVM_FOLDER
        assert p.name.startswith("insights-logs-advancedhunting-devicetvmsoftwarevulnerabilities-001337-")
        assert p.name.endswith("-00000.json")
    assert Path(paths[-1]).parent.name == "2026-10-06"


def test_tvm_device_ids_unique_per_host(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    rows = _rows(tvm.generate("stream", T0, cast, 1337, fixture=small_fixture))
    by_name = {}
    for r in rows:
        by_name.setdefault(r["DeviceName"], set()).add(r["DeviceId"])
    assert all(len(v) == 1 for v in by_name.values())
    ids = [next(iter(v)) for v in by_name.values()]
    assert len(set(ids)) == len(ids)


def test_planted_rows_present(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    cast = s.build_cast(seed=1337)
    rows = _rows(tvm.generate("stream", T0, cast, 1337, fixture=small_fixture))
    got = {(r["DeviceName"], r["CveId"]) for r in rows}
    assert ("win-ep05.lab.local", "CVE-2023-23397") in got
    assert ("srv-fileshare-01.lab.local", "CVE-2025-33073") in got
    assert ("srv-dc-01.lab.local", "CVE-2024-49039") in got
    dc = [r for r in rows if r["CveId"] == "CVE-2024-49039"][0]
    assert dc["OSPlatform"] == "WindowsServer2025" and dc["SoftwareVersion"] == "10.0.26100.1742"
    assert dc["VulnerabilitySeverityLevel"] == "High"


def test_stream_rows_equal_last_seed_day(tmp_path, monkeypatch, small_fixture):
    cast = s.build_cast(seed=1337)
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path / "seed"))
    seed_paths = tvm.generate("seed", T0, cast, 1337, fixture=small_fixture)
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path / "stream"))
    stream_paths = tvm.generate("stream", T0, cast, 1337, fixture=small_fixture)
    assert _rows(stream_paths) == _rows(seed_paths[-1:])


def test_disabled_writes_nothing(tmp_path, monkeypatch, small_fixture):
    monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path))
    monkeypatch.setattr(config, "EXPOSURE_ENABLED", False)
    cast = s.build_cast(seed=1337)
    paths = dx.generate(mode="stream", t0=T0, cast=cast, target_events=200,
                        seed=1337, cve_ids=["CVE-2025-59287"])
    assert not [p for p in paths if "devicetvm" in p]


def test_enabling_exposure_leaves_other_defender_files_identical(tmp_path, monkeypatch, small_fixture):
    cast = s.build_cast(seed=1337)
    monkeypatch.setattr(tvm, "load_checked_fixture", lambda: small_fixture)
    out = {}
    for flag in (False, True):
        # Existing Defender output uses unseeded uuid.uuid4() (incident C), so pin
        # it per run to compare only the effect of the flag.
        seq = random.Random(42)
        monkeypatch.setattr(dx.uuid, "uuid4", lambda: uuid.UUID(int=seq.getrandbits(128), version=4))
        monkeypatch.setattr(config, "VOLUME_BASE", str(tmp_path / str(flag)))
        monkeypatch.setattr(config, "EXPOSURE_ENABLED", flag)
        monkeypatch.setattr(config, "GEN_MAX_WORKERS", 1)
        paths = dx.generate(mode="stream", t0=T0, cast=cast, target_events=500,
                            seed=1337, cve_ids=["CVE-2025-59287"])
        out[flag] = {Path(p).relative_to(tmp_path / str(flag)).as_posix(): Path(p).read_bytes()
                     for p in paths if "devicetvm" not in p}
    assert out[False] == out[True]
