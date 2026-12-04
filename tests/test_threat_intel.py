import json

import pytest
from eth_utils import is_checksum_address

from src.threat_intel import DEFAULT_PATH, ThreatIntel

RAW = json.loads(DEFAULT_PATH.read_text())


@pytest.mark.parametrize("entity", RAW["entities"], ids=lambda e: e["label"])
def test_address_is_valid_eip55_checksum(entity):
    assert is_checksum_address(entity["address"]), entity["address"]


def test_no_duplicate_addresses():
    addrs = [e["address"].lower() for e in RAW["entities"]]
    assert len(addrs) == len(set(addrs))


def test_categories_are_defined():
    for e in RAW["entities"]:
        assert e["category"] in RAW["categories"]


def test_lookup_is_case_insensitive():
    ti = ThreatIntel()
    router = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
    assert ti.category_of(router) == "mixer"
    assert ti.color_of(router.upper().replace("0X", "0x")) == "#d62728"
    assert ti.category_of("0x" + "0" * 40) == "unattributed"
