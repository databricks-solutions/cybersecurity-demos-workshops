import json
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import _utils as u


def test_iso8601_z_suffix():
    ts = datetime(2026, 5, 13, 12, 34, 56, 789012, tzinfo=timezone.utc)
    s = u.iso8601(ts)
    assert s.endswith("Z")
    assert s.startswith("2026-05-13T12:34:56")


def test_epoch_seconds_str_matches_crowdstrike_shape():
    # CrowdStrike samples use "1660434667.610"-style strings.
    # 1660434667 = 2022-08-13T23:51:07Z
    ts = datetime(2022, 8, 13, 23, 51, 7, 610000, tzinfo=timezone.utc)
    s = u.epoch_seconds_str(ts)
    assert s == "1660434667.610"


def test_random_jitter_within_bounds():
    rng = u.make_rng(42)
    base = datetime(2026, 5, 13, 12, 0, 0, tzinfo=timezone.utc)
    for _ in range(100):
        out = u.random_jitter(base, max_minutes=10, rng=rng)
        delta = (out - base).total_seconds()
        assert 0 <= delta <= 10 * 60


def test_uuid_hex_is_32_lowercase_hex():
    rng = u.make_rng(1)
    eid = u.uuid_hex(rng)
    assert len(eid) == 32
    assert eid == eid.lower()
    assert all(c in "0123456789abcdef" for c in eid)


def test_write_jsonl_roundtrip(tmp_path):
    events = [{"a": 1}, {"a": 2, "b": "x"}]
    out = tmp_path / "events.jsonl"
    u.write_jsonl(events, str(out))
    assert out.exists()
    with open(out, "rt", encoding="utf-8") as f:
        lines = [json.loads(line) for line in f]
    assert lines == events


def test_write_xml_wraps_in_events_root(tmp_path):
    e1 = ET.Element("Event")
    ET.SubElement(e1, "EventID").text = "4624"
    out = tmp_path / "events.xml"
    u.write_xml([e1], str(out))
    assert out.exists()
    with open(out, "rt", encoding="utf-8") as f:
        text = f.read()
    assert text.startswith("<?xml")
    assert "<Events>" in text
    assert "<Event>" in text
    assert "<EventID>4624</EventID>" in text


def test_write_xml_chunked_splits_at_chunk_size(tmp_path):
    elements = []
    for i in range(2500):
        el = ET.Element("Event")
        ET.SubElement(el, "EventID").text = str(i)
        elements.append(el)
    paths = u.write_xml_chunked(elements, str(tmp_path), prefix="batch", chunk_size=1000)
    # 2500 records / 1000 chunk = 3 files (1000 + 1000 + 500)
    assert len(paths) == 3
    assert all(p.endswith(".xml") for p in paths)
    # Verify chunk boundaries
    with open(paths[0]) as f:
        first_text = f.read()
    assert "<EventID>0</EventID>" in first_text
    assert "<EventID>999</EventID>" in first_text
    assert "<EventID>1000</EventID>" not in first_text
    with open(paths[2]) as f:
        last_text = f.read()
    assert "<EventID>2000</EventID>" in last_text
    assert "<EventID>2499</EventID>" in last_text


def test_write_xml_chunked_empty_input_writes_no_files(tmp_path):
    paths = u.write_xml_chunked([], str(tmp_path), prefix="batch", chunk_size=1000)
    assert paths == []


def test_compressed_raw_files_hold_the_same_lines(tmp_path, monkeypatch):
    import gzip
    import config
    events = [{"a": 1, "b": "x"}, {"a": 2}]
    plain = u.write_jsonl(events, str(tmp_path / "p" / "e.jsonl"))
    monkeypatch.setattr(config, "COMPRESS_RAW", True)
    packed = u.write_jsonl(events, str(tmp_path / "z" / "e.jsonl"))
    assert packed.endswith("e.jsonl.gz") and gzip.decompress(open(packed, "rb").read()) == open(plain, "rb").read()
    xml = u.write_xml([u.ET.Element("Event")], str(tmp_path / "z" / "e.xml"))   # XML stays plain
    assert xml.endswith(".xml") and b"<Events><Event /></Events>" in open(xml, "rb").read()


def test_parallel_writes_write_every_file_before_the_block_ends(tmp_path):
    with u.parallel_writes(workers=4):
        paths = [u.write_jsonl([{"i": i}], str(tmp_path / f"d{i % 3}" / f"f{i}.jsonl")) for i in range(40)]
    assert all(open(p).read() == f'{{"i":{i}}}\n' for i, p in enumerate(paths))
