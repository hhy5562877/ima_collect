#!/usr/bin/env python3
"""段 A/B：遍历知识库全部目录与媒体，经加密通道换签，合并为 signed_urls_refreshed.json。

实际实现在 ima_collect.refresh，本文件只做命令行入口。

用法:
    python scripts/01_refresh_signed_urls.py           # 全流程
    python scripts/01_refresh_signed_urls.py a         # 只跑段 A（网络换签）
    python scripts/01_refresh_signed_urls.py b         # 只跑段 B（离线合并）
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ima_collect import refresh

if __name__ == "__main__":
    refresh.main()
