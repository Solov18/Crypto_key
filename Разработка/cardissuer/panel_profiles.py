"""Extensible panel compatibility declarations, separate from card detection.

Compatibility describes the memory layout only. A successful issue still needs
the panel's actual SL1 key and a real panel acceptance test.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PanelProfile:
    profile_id: str
    label: str
    protocol: str
    sector_count: int
    authorization_sector: int
    acl: str
    gpb: str
    key_kinds: tuple[str, ...]

    def structure_matches(self, protocol: str, sector_count: int) -> bool:
        return protocol == self.protocol and sector_count == self.sector_count


SL1_CLASSIC_1K = PanelProfile(
    profile_id="SL1_CLASSIC_1K",
    label="SL1 · Classic 1K · сектор 13",
    protocol="ISO14443-A",
    sector_count=16,
    authorization_sector=13,
    acl="0870FF",
    gpb="69",
    key_kinds=("A", "B"),
)

PANEL_PROFILES: dict[str, PanelProfile] = {SL1_CLASSIC_1K.profile_id: SL1_CLASSIC_1K}


def compatible_profiles(protocol: str, sector_count: int) -> tuple[PanelProfile, ...]:
    return tuple(profile for profile in PANEL_PROFILES.values()
                 if profile.structure_matches(protocol, sector_count))
