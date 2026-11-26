from pathlib import Path

import pytest

DATA = Path(__file__).resolve().parent.parent / "data"


@pytest.fixture(scope="session")
def sysmon_path():
    return DATA / "sysmon.jsonl"


@pytest.fixture(scope="session")
def zeek_path():
    return DATA / "conn.log"
