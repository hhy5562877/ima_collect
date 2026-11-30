"""清单与磁盘的一一对应关系。"""
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ima_collect.paths import OUT_MANIFEST, OUT_ROOT

import pytest


pytestmark = pytest.mark.skipif(
    not os.path.exists(OUT_MANIFEST),
    reason="尚无落地数据（先跑 scripts/11_fetch_full.py）",
)


def test_清单行数与磁盘文件数一致():
    with open(OUT_MANIFEST, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    disk = sum(len(files) for _, _, files in os.walk(OUT_ROOT))
    assert len(rows) == disk


def test_清单每条都指向存在的文件():
    with open(OUT_MANIFEST, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    missing = [r["saved_path"] for r in rows if not os.path.exists(r["saved_path"])]
    assert missing == []
