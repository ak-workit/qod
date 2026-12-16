"""The AWS partitions workload identity accepts: aws-partitions.json, a copy of the server's
src/main/resources/workload/aws-partitions.json, read the same way on both sides."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources


@dataclass(frozen=True)
class AwsPartition:
    id: str
    region_regex: str
    dns_suffix: str

    def holds(self, region: str) -> bool:
        return re.fullmatch(self.region_regex, region, flags=re.ASCII) is not None

    def sts_endpoint(self, region: str) -> str:
        return f"https://sts.{region}.{self.dns_suffix}/"


@lru_cache(maxsize=1)
def partitions() -> tuple[AwsPartition, ...]:
    text = resources.files("qod_cli").joinpath("aws-partitions.json").read_text(encoding="utf-8")
    return tuple(
        AwsPartition(p["id"], p["regionRegex"], p["dnsSuffix"]) for p in json.loads(text)["partitions"]
    )


def for_region(region: str) -> AwsPartition | None:
    return next((p for p in partitions() if p.holds(region)), None)
