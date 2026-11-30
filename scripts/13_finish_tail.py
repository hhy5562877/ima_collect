#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""收尾：补齐 manifest 中 saved_path 缺失的预览图（WAF 挑战页后串行退避重试）。"""
import csv
import json
import os
import random
import re
import time

import requests

from ima_collect.paths import OUT_ROOT as _OUT_ROOT, OUT_MANIFEST as _OUT_MANIFEST, SIGNED_REFRESHED as _SIGNED
here = os.path.dirname(_OUT_ROOT)


def safe_folder(fp):
    parts = [re.sub(r'[/\\:*?"<>|\r\n\t]', "_", p).strip() for p in (fp or "").replace("\\", "/").split("/")]
    return os.path.join(*[p for p in parts if p]) or "_root"


def main():
    rows = list(csv.DictReader(open(_OUT_MANIFEST, encoding="utf-8-sig")))
    nofile = [r for r in rows if not r["saved_path"] or not os.path.exists(r["saved_path"])]
    d = json.load(open(_SIGNED, encoding="utf-8"))
    lk = {o["object_id"]: o for o in d["objects"]}
    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
        "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Referer": "https://ima.qq.com/",
    })
    ok = fail = 0
    for i, r in enumerate(nofile):
        o = lk.get(r["object_id"])
        if not o:
            fail += 1
            continue
        u = o["urls"][0]
        got = None
        for att in range(5):
            try:
                x = s.get(u, timeout=25)
                if x.status_code == 200 and x.content.startswith(b"\xff\xd8\xff"):
                    got = x.content
                    break
            except Exception:
                pass
            time.sleep(3 + att * 3 + random.random() * 2)
        if not got:
            fail += 1
            print("still-bad", r["object_id"][:26])
            continue
        ext = ".jpg" if r["object_kind"] == "image" else os.path.splitext(r["object_id"])[1]
        uid = re.sub(r"[^0-9A-Za-z._-]", "_", r["object_id"])[:48]
        dest = os.path.join(_OUT_ROOT, safe_folder(r["folder_path"]), uid + ext)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(got)
        r["saved_path"] = dest
        r["bytes"] = str(len(got))
        r["http_status"] = "200"
        r["failure_reason"] = "waf_retry_ok"
        ok += 1
        print("ok", i + 1, r["object_id"][:26])
    fields = list(csv.DictReader(open(_OUT_MANIFEST, encoding="utf-8-sig")).fieldnames)
    tmp = os.path.join(here, "full.manifest.csv.part")
    with open(tmp, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, _OUT_MANIFEST)
    print(f"ok={ok} fail={fail}")


if __name__ == "__main__":
    main()
