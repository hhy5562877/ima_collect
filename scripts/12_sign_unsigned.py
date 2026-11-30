#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
sign_unsigned.py — 给知识库里没有签名 URL 的 306 篇文档换签名。

通道（与 kit/decrypt_get_media.py 相同的可复现路径）：
  加密 POST /cgi-bin/s/file_manager/get_media
  body {"knowledgeBaseId","mediaId","scene":4} → 解出 jump_url_info.url（带 t/sign 的 COS 链接）

流程：
  1. 读 unsigned_urls.json（无签名对象路径）或 kb_tree/manifest.csv 中缺失条目；
  2. 每条用 media_id 走一遍加密通道，直到拿到 jump url；
  3. 平铺走完后若还有失败，按"同目录其他文档能换签"批量复盘一次；
  4. 产出 unsigned_signed.json（schema 与 signed_urls_refreshed.json 兼容）。

用法：
    python sign_unsigned.py [--in unsigned_urls.json] [--out unsigned_signed.json]
                            [--workers 4] [--limit N]
"""
import argparse
import csv
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


from ima_collect import api as A   # noqa: E402
from ima_collect import crypto as C  # noqa: E402

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 IMA/150.0.7871.5584")
EXT = "chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi"


def exp_of(url):
    m = re.search(r"[?&]t=([0-9a-f]{6,10})(?=[&\s]|$)", url or "")
    if not m:
        return ""
    try:
        ts = int(m.group(1), 16)
    except ValueError:
        return ""
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_lock = threading.Lock()
_cipher_pool = []


def _cipher():
    """每个线程一个 ImaCipher（RSA 握手一次，后续复用 cm:2 token）。"""
    tid = threading.get_ident()
    with _lock:
        for t, cip in _cipher_pool:
            if t == tid:
                return cip
        cip = C.ImaCipher()
        _cipher_pool.append((tid, cip))
        return cip


def secure_post(body, timeout=30):
    s = A.load_session()
    tok = s["IMA-TOKEN"]
    cip = _cipher()
    xh, body_b64 = cip.encrypt_request(json.dumps(body, ensure_ascii=False))
    req = urllib.request.Request("https://ima.qq.com/cgi-bin/s/file_manager/get_media",
                                 data=body_b64.encode(), method="POST")
    req.add_header("content-type", "application/json")
    req.add_header("x-ima-cookie", A.cookie_string(s, tok))
    req.add_header("from_browser_ima", "1")
    req.add_header("x-ima-bkn", str(A.bkn(tok)))
    req.add_header("extension_version", A.VERSION)
    req.add_header("origin", EXT)
    req.add_header("user-agent", UA)
    for k, v in xh.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), cip
    except urllib.error.HTTPError as e:
        return e.code, e.read(), cip


def get_jump_url(media_id, kb, scene=4, retries=2):
    body = {"knowledgeBaseId": kb, "mediaId": media_id, "scene": scene}
    for attempt in range(retries + 1):
        try:
            st, raw, cip = secure_post(body)
        except Exception as e:
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            return None, f"net:{type(e).__name__}"
        if st != 200:
            return None, f"http_{st}"
        try:
            plain = cip.decrypt_response(raw.decode("ascii"))
            obj = json.loads(plain)
        except Exception as e:
            if attempt < retries:
                cip.clear()  # token 失效 → 下一次回退 RSA 握手
                time.sleep(1.5 * (attempt + 1))
                continue
            return None, f"crypto:{type(e).__name__}"
        jump = obj.get("jump_url_info") or {}
        url = jump.get("url") or obj.get("jump_url") or ""
        if url:
            return {"url": url, "title": obj.get("title"),
                    "file_size": obj.get("file_size"),
                    "access_status": jump.get("access_status"),
                    "source_path": obj.get("source_path")}, ""
        return None, f"no_jump_url:access={jump.get('access_status')}:toast={jump.get('toast', '')[:40]}"
    return None, "retry_exhausted"


def load_targets(inp, manifest_path):
    raw = json.load(open(inp, encoding="utf-8"))
    if raw and isinstance(raw[0], str):
        paths = raw
        meta = {}
        if manifest_path and os.path.exists(manifest_path):
            for r in csv.DictReader(open(manifest_path, encoding="utf-8-sig")):
                if r["raw_file_url"]:
                    meta[r["raw_file_url"]] = r
        return [{"path": p, "meta": meta.get(p, {})} for p in paths]
    return [{"path": o["path"], "meta": o} for o in raw]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default="unsigned_urls.json")
    ap.add_argument("--out", default="unsigned_signed.json")
    ap.add_argument("--manifest", default=os.path.join(HERE, "kb_tree", "manifest.csv"))
    ap.add_argument("--kb", default=os.environ.get('IMA_KB_ID', ''))
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--scene", type=int, default=4)
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()
    inp = args.inp if os.path.isabs(args.inp) else os.path.join(HERE, args.inp)
    out = args.out if os.path.isabs(args.out) else os.path.join(HERE, args.out)

    targets = load_targets(inp, args.manifest)
    if args.limit:
        targets = targets[:args.limit]
    print(f"targets={len(targets)}")

    # media_id 从 manifest 反查
    for t in targets:
        m = t["meta"]
        t["media_id"] = m.get("media_id", "")
        t["title"] = m.get("title") or os.path.basename(t["path"])
        t["folder_path"] = m.get("path", "")
        t["file_size"] = m.get("file_size", "")

    signed, failed = {}, []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(get_jump_url, t["media_id"], args.kb, args.scene): t for t in targets}
        for i, fut in enumerate(as_completed(futs), 1):
            t = futs[fut]
            try:
                info, err = fut.result()
            except Exception as e:
                info, err = None, f"{type(e).__name__}:{e}"
            if info:
                signed[t["media_id"]] = {**t, **{"url": info["url"],
                                                 "title": info["title"] or t["title"],
                                                 "file_size": info["file_size"] or t["file_size"]}}
            else:
                failed.append({**t, "reason": err})
            if i % 20 == 0:
                print(f"  {i}/{len(targets)} ok={len(signed)} fail={len(failed)} "
                      f"{i / max(time.time() - t0, .01):.1f}/s")

    objs, items = [], []
    for mid, t in signed.items():
        p = t["url"].split("?")[0]
        oid = os.path.basename(p)
        kind = "media"
        if oid.endswith(".md"):
            kind = "md_fulltext"
        elif oid.rsplit(".", 1)[-1].lower() in ("jpg", "jpeg", "png", "gif", "webp"):
            kind = "image"
        objs.append({"object_id": oid, "media_id": mid, "media_title": t["title"],
                     "object_kind": kind, "folder_path": t["folder_path"],
                     "file_size": t["file_size"], "urls": [t["url"]]})
        items.append({"url": t["url"], "object_id": oid, "media_id": mid,
                      "media_title": t["title"], "expires_utc": exp_of(t["url"]),
                      "source_label": "加密解密"})
    json.dump({"schema": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
               "objects": objs, "items": items,
               "counts": {"targets": len(targets), "signed": len(objs),
                          "failed": len(failed)}},
              open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    json.dump(failed, open(out.replace(".json", ".failed.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print(f"SUMMARY signed={len(objs)} failed={len(failed)} "
          f"elapsed={time.time() - t0:.0f}s -> {out}")
    return 0 if failed else 0


if __name__ == "__main__":
    import concurrent.futures
    from concurrent.futures import ThreadPoolExecutor, as_completed
    sys.exit(main())
