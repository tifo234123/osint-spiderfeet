"""Static starting points for source discovery. A seed is only ever a candidate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from sentinelforge_shared.schemas import NetworkTier, SourceType


@dataclass(frozen=True, slots=True)
class SeedSource:
    canonical_url_or_handle: str
    source_type: SourceType
    network_tier: NetworkTier
    description: str


CLEARNET_SEEDS: Final[tuple[SeedSource, ...]] = (
    SeedSource(
        "https://pastebin.com",
        SourceType.PASTE_SITE,
        NetworkTier.CLEARNET,
        "Public paste site where leaked credential dumps are often first posted",
    ),
    SeedSource(
        "https://gist.github.com",
        SourceType.PASTE_SITE,
        NetworkTier.CLEARNET,
        "Public gists, a common place for accidentally published secrets and configs",
    ),
    SeedSource(
        "https://rentry.co",
        SourceType.PASTE_SITE,
        NetworkTier.CLEARNET,
        "Markdown paste service used to share leak announcements",
    ),
    SeedSource(
        "https://paste.ee",
        SourceType.PASTE_SITE,
        NetworkTier.CLEARNET,
        "Public paste site indexed for leaked data",
    ),
)

# Ahmia indexes onion services over the clearnet and filters abuse material out of it.
AHMIA_SEED: Final = SeedSource(
    "https://ahmia.fi",
    SourceType.PASTE_SITE,
    NetworkTier.CLEARNET,
    "Clearnet search index of onion services",
)

# Synthetic v3 addresses that name no service: they exercise the onion path end to end.
# A deployment registers its real onion sources through the review queue instead.
ONION_SEEDS: Final[tuple[SeedSource, ...]] = (
    SeedSource(
        "http://" + "a" * 56 + ".onion",
        SourceType.LEAK_FORUM,
        NetworkTier.TOR_ONION,
        "Synthetic onion leak forum, replaced by the operator's own sources",
    ),
    SeedSource(
        "http://" + "b" * 56 + ".onion",
        SourceType.PASTE_SITE,
        NetworkTier.TOR_ONION,
        "Synthetic onion paste site, replaced by the operator's own sources",
    ),
)


def all_seeds() -> list[SeedSource]:
    return [*CLEARNET_SEEDS, AHMIA_SEED, *ONION_SEEDS]


__all__ = ["AHMIA_SEED", "CLEARNET_SEEDS", "ONION_SEEDS", "SeedSource", "all_seeds"]
