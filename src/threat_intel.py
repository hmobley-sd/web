"""Load and query data/threat_intel.json.

Matching is case-insensitive: Etherscan returns lowercase addresses, while the
database stores EIP-55 checksummed ones.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "threat_intel.json"
UNATTRIBUTED = "unattributed"


@dataclass(frozen=True)
class Entity:
    address: str
    label: str
    entity: str
    category: str
    tags: tuple[str, ...] = ()
    sanctions: dict = field(default_factory=dict, hash=False, compare=False)
    notes: str = ""
    le_portal: str = ""

    @property
    def is_actively_sanctioned(self) -> bool:
        return self.sanctions.get("status") == "active"


class ThreatIntel:
    def __init__(self, path: str | Path = DEFAULT_PATH):
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        self.meta: dict = raw["meta"]
        self.categories: dict[str, dict] = raw["categories"]
        self._by_addr: dict[str, Entity] = {}
        for e in raw["entities"]:
            ent = Entity(
                address=e["address"],
                label=e["label"],
                entity=e["entity"],
                category=e["category"],
                tags=tuple(e.get("tags", ())),
                sanctions=e.get("sanctions", {}),
                notes=e.get("notes", ""),
                le_portal=e.get("le_portal", ""),
            )
            self._by_addr[ent.address.lower()] = ent

    def __len__(self) -> int:
        return len(self._by_addr)

    def __contains__(self, address: str) -> bool:
        return address.lower() in self._by_addr

    def lookup(self, address: str) -> Entity | None:
        return self._by_addr.get(address.lower())

    def category_of(self, address: str) -> str:
        ent = self.lookup(address)
        return ent.category if ent else UNATTRIBUTED

    def color_of(self, address: str) -> str:
        return self.categories[self.category_of(address)]["hex"]

    def flag_path(self, path: Iterable[str]) -> list[Entity]:
        """Return every known entity a path of addresses touches."""
        return [e for a in path if (e := self.lookup(a))]
