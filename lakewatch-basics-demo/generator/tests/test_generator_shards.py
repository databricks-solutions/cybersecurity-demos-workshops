"""The fan-out of the generator job: the shards of a source write the same files as one run (the folders
of the split sources: test_source_folders.py)."""
import re
from datetime import datetime, timezone

import _scenario
import _windows_events_xml as win
import config


def test_shards_write_the_same_files_as_one_run(tmp_path):
    """The fan-out of the job: shard k of n writes the chunks i with i % n == k (and shard 0 the incidents)."""
    saved = (config.VOLUME_BASE, config.SEED_HISTORY_DAYS, config.GEN_MAX_WORKERS, config.GEN_CHUNK_SIZE,
             config.SHARD, config.SHARDS, config.PLANT_INCIDENTS)
    t0, cast = datetime(2026, 12, 4, 20, 0, tzinfo=timezone.utc), _scenario.build_cast(seed=1337)

    def run(base, shards):
        for shard in range(shards):
            config.VOLUME_BASE, config.SHARD, config.SHARDS = str(base), shard, shards
            win.generate(mode="seed", t0=t0, cast=cast, target_events=4500, seed=1337)
        root = base / config.SOURCE_DIRS["windows_events_xml"]
        # ActivityID, LogonGuid and a few more are a random uuid4 in every run
        uuid = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        return {p.relative_to(root): uuid.sub("u", p.read_text()) for p in root.rglob("*.xml")}

    try:
        config.SEED_HISTORY_DAYS, config.GEN_MAX_WORKERS, config.GEN_CHUNK_SIZE, config.PLANT_INCIDENTS = 2, 1, 1000, True
        one, three = run(tmp_path / "one", 1), run(tmp_path / "three", 3)
    finally:
        (config.VOLUME_BASE, config.SEED_HISTORY_DAYS, config.GEN_MAX_WORKERS, config.GEN_CHUNK_SIZE,
         config.SHARD, config.SHARDS, config.PLANT_INCIDENTS) = saved
    assert len(one) > 5 and one == three
