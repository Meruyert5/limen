from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def sources() -> dict:
    return load(ROOT / "capture" / "sources.json")


@pytest.fixture(scope="session")
def captures(sources) -> dict:
    return {c["id"]: c for c in sources["captures"]}


@pytest.fixture(scope="session")
def detections() -> dict:
    return load(ROOT / "data" / "detections.json")


@pytest.fixture(scope="session")
def dataset() -> dict:
    return load(ROOT / "data" / "manifest.json")


@pytest.fixture(scope="session")
def alert() -> dict:
    return load(ROOT / "handoff" / "alert.json")


@pytest.fixture(scope="session")
def evidence() -> dict:
    return load(ROOT / "handoff" / "evidence.json")


@pytest.fixture(scope="session")
def capture_record() -> dict:
    return load(ROOT / "handoff" / "capture.json")


@pytest.fixture(scope="session")
def events_by_id(captures):
    cache: dict[str, dict[str, dict]] = {}

    def get(capture_id: str) -> dict[str, dict]:
        if capture_id not in cache:
            found: dict[str, dict] = {}
            with gzip.open(ROOT / "data" / "events" / f"{capture_id}.ndjson.gz", "rt", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        event = json.loads(line)
                        found[event["id"]] = event
            cache[capture_id] = found
        return cache[capture_id]

    return get
