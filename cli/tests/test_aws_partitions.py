"""The AWS partition table: the CLI's copy equals the server's, and both equal botocore's."""
from pathlib import Path

import pytest

from qod_cli import aws_partitions

PACKAGED = Path(__file__).resolve().parents[1] / "src" / "qod_cli" / "aws-partitions.json"
CANONICAL = (
    Path(__file__).resolve().parents[2] / "src" / "main" / "resources" / "workload" / "aws-partitions.json"
)
IDS = ("aws", "aws-cn", "aws-us-gov", "aws-eusc")


def test_packaged_copy_matches_the_server_table():
    if not CANONICAL.exists():
        pytest.skip("not in a checkout")
    assert PACKAGED.read_bytes() == CANONICAL.read_bytes(), f"refresh it: cp {CANONICAL} {PACKAGED}"


@pytest.mark.parametrize(
    "region,partition",
    [
        ("us-east-1", "aws"),
        ("il-central-1", "aws"),
        ("cn-north-1", "aws-cn"),
        ("us-gov-west-1", "aws-us-gov"),
        ("eusc-de-east-1", "aws-eusc"),
    ],
)
def test_for_region(region, partition):
    assert aws_partitions.for_region(region).id == partition


@pytest.mark.parametrize("region", ["us-iso-east-1", "us-isob-east-1", "eu-isoe-west-1", "", "us-east-1a", "US-EAST-1"])
def test_isolated_and_malformed_regions_have_no_partition(region):
    assert aws_partitions.for_region(region) is None


def test_sts_endpoint_uses_the_partition_domain():
    assert aws_partitions.for_region("cn-north-1").sts_endpoint("cn-north-1") == "https://sts.cn-north-1.amazonaws.com.cn/"
    assert aws_partitions.for_region("eusc-de-east-1").sts_endpoint("eusc-de-east-1") == "https://sts.eusc-de-east-1.amazonaws.eu/"


def test_table_matches_botocore():
    loaders = pytest.importorskip("botocore.loaders")
    theirs = {p["id"]: p for p in loaders.Loader().load_data("partitions")["partitions"]}
    ours = {p.id: p for p in aws_partitions.partitions()}
    assert tuple(ours) == IDS
    for pid in IDS:
        assert ours[pid].region_regex == theirs[pid]["regionRegex"], pid
        assert ours[pid].dns_suffix == theirs[pid]["outputs"]["dnsSuffix"], pid
        for region in theirs[pid]["regions"]:
            if region == f"{pid}-global":
                # botocore's pseudo-region for a partition's global endpoints: no regional STS
                # endpoint (sts.aws-global.amazonaws.com) exists, so no partition may place it.
                assert aws_partitions.for_region(region) is None, region
            else:
                assert aws_partitions.for_region(region).id == pid, region
