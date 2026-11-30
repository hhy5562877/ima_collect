#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
fetch_full.py — 全库落地：signed_urls_refreshed.json → <out_root>/<folder_path>/<title>

与 fetch_har.py 的差异：
  * 38400 级别对象、5.3 GB 体积 → 64 线程池 + 按过期时间索引导航。
  * 目录按 folder_path 还原；文件名 = media_title（缺失则 object_id），
    同目录同名再追加 object_id 前缀去冲突。
  * 分卷清单：manifest.csv 先写，每卷（默认 300 条）一份 state/vol_XX.json，
    便于中断续跑与分包下载。
  * 续跑：state/ 下已有字节数的条目跳过；失败进 retry_queue_full.json。
  * 签名过期（401/403/404/400）不重试，直接记 expired:<status>。
  * 206 处理：去掉 Range 重发 → 仍 206 则按 Content-Range 分段拼接。

用法：
    python fetch_full.py --urls signed_urls_refreshed.json --out-root full
                          [--workers 64] [--vol-size 300] [--only md|image|media]
                          [--limit N] [--dry-run]
"""
import argparse
import csv
import json
import os
import re
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import random

import requests

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/150.0.0.0 Safari/537.36"
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
EXPIRED_STATUS = {400, 401, 403, 404}

MANIFEST_FIELDS = ["object_id", "media_id", "media_title", "object_kind", "folder_path",
                   "file_size", "saved_path", "http_status", "bytes", "md5_ok",
                   "failure_reason", "t_expires_utc", "url"]


def iso_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_seg(s):
    s = re.sub(r'[/\\:*?"<>|\r\n\t]', "_", s).strip()
    s = re.sub(r"_+", "_", s)
    return s


def safe_folder(fp):
    """folder_path 保留层级；每段清洗，空段丢弃。"""
    if not fp:
        return "_root"
    parts = [safe_seg(p) for p in fp.split("/")]
    return os.path.join(*[p for p in parts if p]) or "_root"


def safe_title(t):
    t = safe_seg(t)
    return t[:200] or "unnamed"


class _NS:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def build_jobs(data, only=None, limit=None, out_root="_"):
    """objects[] → 下载任务；同一 object_id 只保留一次（folder_path 缺失的补副本丢弃）。"""
    objs = data["objects"]
    seen = {}
    jobs = []
    for o in objs:
        oid = o["object_id"]
        if oid in seen:
            # 重复 object（封面被 加密解密/会话刷新 双份收录）：合并 folder_path
            if "folder_path" in o and not seen[oid].get("folder_path"):
                seen[oid]["folder_path"] = o["folder_path"]
            continue
        kind = o["object_kind"]
        if only == "md" and kind != "md_fulltext":
            continue
        if only == "image" and kind != "image":
            continue
        if only == "media" and kind != "media":
            continue
        seen[oid] = o
        jobs.append(o)
    if limit:
        jobs = jobs[:limit]
    for o in jobs:
        o["_folder"] = safe_folder(o.get("folder_path") or "")
        o["_name"] = safe_title(o.get("media_title") or o["object_id"])
    # 最终路径全集唯一：以 (目录, 文件名) 为键，冲突项追加 object_id 前缀后重算 PK
    for _round in range(3):
        pk_map = defaultdict(list)
        for o in jobs:
            o["_pk"] = (_dest_for(o, _NS(out_root=out_root))[1].lower())
            pk_map[o["_pk"]].append(o)
        clash = [g for g in pk_map.values() if len(g) > 1]
        if not clash:
            break
        for g in clash:
            for o in g:
                if not o["_name"].startswith(o["object_id"][:10]):
                    uid = re.sub(r"[^0-9A-Za-z._-]", "_", o["object_id"])[:48]
                    o["_name"] = f"{uid}_{o['_name']}"
    # 第三轮仍冲突（极端同名同 id）：后缀序号
    for _pk, g in pk_map.items():
        if len(g) > 1:
            for i, o in enumerate(g):
                o["_name"] = f"{i:02d}_{o['_name']}"
    return jobs


def load_state(state_dir):
    done = {}
    for f in os.listdir(state_dir) if os.path.isdir(state_dir) else []:
        if not f.endswith(".json"):
            continue
        try:
            part = json.load(open(os.path.join(state_dir, f), encoding="utf-8"))
        except Exception:
            continue
        for r in part.get("rows", []):
            if (r.get("bytes") and str(r.get("http_status")) in ("200", "206", "EXISTS")
                    and not str(r.get("failure_reason", "")).startswith("weak_validation")
                    and r.get("saved_path") and os.path.exists(r["saved_path"])):
                with open(r["saved_path"], "rb") as fh:
                    head = fh.read(64)
                if is_waf_page(head):
                    continue
                done[r["object_id"]] = r
    return done


def is_waf_page(data):
    return bool(data) and len(data) < 8000 and data[:1] == b"<"


def parse_cr(v):
    m = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", v or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), (None if m.group(3) == "*" else int(m.group(3)))


def _sniff_ext(data):
    """按内容魔数给出真实扩展名（仅弱校验落盘修正扩展时用）。"""
    if not data:
        return ""
    if data.startswith(JPEG_MAGIC):
        return ".jpg"
    if data.startswith(PNG_MAGIC):
        return ".png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    if data[:4] == b"GIF8":
        return ".gif"
    if data[:5] == b"%PDF-":
        return ".pdf"
    if data[:4] == b"PK":
        return ".zip"
    if data[:4] == bytes([0xd0, 0xcf, 0x11, 0xe0]):
        return ".doc"
    if data[:2] == b"BM":
        return ".bmp"
    return ""


def validate(o, data):
    kind = o["object_kind"]
    if not data:
        return False, "empty_body"
    if kind == "md_fulltext":
        head = data[:4096].decode("utf-8", "ignore")
        if head.startswith("---"):
            end = head.find("\n---", 3)
            if end > 0 and re.search(r"^(标题|title)\s*:", head[3:end], re.M):
                return True, ""
            return True, "frontmatter_no_title"  # 弱校验：仍算成功，日志备注
        if head.lstrip().startswith(">"):
            return True, "md_quote_header"  # 公众号转存常见
        stripped = head.lstrip("\ufeff \t\r\n")
        first = stripped.splitlines()[0].strip() if stripped else ""
        if first.startswith("# ") and len(first) > 2:
            return True, "h1_title_no_frontmatter"
        # 知识库大量正文 md 直接以「标题行 + 空行 + 发文机关：…」开头，无 # 无 ---
        if first and len(first) <= 120:
            head_all = data[:8192].decode("utf-8", "ignore")
            if re.search(r"发文机关|发布日期|生效日期|时效性|文号|入库编号|索引号", head_all):
                return True, "plain_title_line"
        return False, "no_frontmatter_or_title"
    if kind == "image":
        if data.startswith(JPEG_MAGIC) or data.startswith(PNG_MAGIC):
            return True, ""
        # 扫描图可能是其他位图格式（webp/gif/bmp）——按 mime 推断
        if data[:4] in (b"RIFF", b"GIF8", b"BM\x00"):
            return True, "image_nonjpeg"
        return False, f"bad_magic_{data[:8].hex()}"
    # media：按扩展名做宽松校验，不判内容
    return True, ""


_sess_local = threading.local()


def _sess():
    s = getattr(_sess_local, "s", None)
    if s is None:
        s = requests.Session()
        s.headers.update({"User-Agent": UA,
                          "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
                          "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                          "Referer": "https://ima.qq.com/"})
        s.mount("https://", requests.adapters.HTTPAdapter(pool_connections=4, pool_maxsize=4))
        _sess_local.s = s
    return s


def exp_of(url):
    """从签名 URL 的 t 参数（小写十六进制 Unix 秒）换算 UTC 过期时间。"""
    m = re.search(r"[?&]t=([0-9a-f]{6,10})(?=[&\s]|$)", url or "")
    if not m:
        return ""
    try:
        ts = int(m.group(1), 16)
    except ValueError:
        return ""
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_one(o, args):
    """GET 签名 URL。返回 dict；线程本地 Session 复用连接。"""
    oid = o["object_id"]
    urls = o.get("urls") or []
    if not urls:
        return {"object_id": oid, "status": "ERR", "reason": "no_url", "data": None, "exp": ""}
    sess = _sess()
    last_err = None
    for url in urls:
        exp = exp_of(url)
        r = None
        for attempt in range(args.retries + 1):
            try:
                if args.jitter:
                    time.sleep(random.uniform(0, args.jitter))
                r = sess.get(url, timeout=(10, args.timeout), allow_redirects=True)
                break
            except requests.RequestException as e:
                last_err = f"net:{type(e).__name__}"
                time.sleep(min(1.2 * (attempt + 1), 4))
        if r is None:
            continue
        last_err = f"http_{r.status_code}"
        if r.status_code in EXPIRED_STATUS:
            return {"object_id": oid, "status": r.status_code,
                    "reason": f"expired_or_denied:{r.status_code}", "data": None, "exp": exp}
        if r.status_code not in (200, 206):
            continue
        declared = 0
        side = o.get("file_size")
        if side is not None and str(side).isdigit():
            declared = int(side)
        body = r.content
        status, note = r.status_code, ""
        if status == 206 or (declared and len(body) < declared):
            try:
                r2 = sess.get(url, timeout=(10, args.timeout))
                if r2.status_code == 200 and not r2.headers.get("Content-Range")                         and len(r2.content) >= (declared or len(body)):
                    body, status, note = r2.content, 200, "no_range_full"
                else:
                    cr = parse_cr((r2.headers.get("Content-Range") if r2.status_code in (200, 206) else None)
                                  or r.headers.get("Content-Range"))
                    total = (cr[2] if cr else None) or declared
                    if total and (len(body) < total or status == 206):
                        buf = bytearray()
                        start = 0
                        while start < total:
                            end = min(start + (1 << 20) - 1, total - 1)
                            rr = sess.get(url, timeout=(10, args.timeout),
                                          headers={"Range": f"bytes={start}-{end}"})
                            if rr.status_code not in (200, 206) or not rr.content:
                                note = f"segment_abort_{start}"
                                break
                            buf.extend(rr.content)
                            start += len(rr.content)
                            if rr.status_code == 200 and start >= total:
                                break
                        body, status, note = bytes(buf), 200, f"segmented_{len(buf)}"
            except requests.RequestException as e:
                note = f"no_range_fail:{type(e).__name__}"
        if is_waf_page(body):
            last_err = f"waf_challenge_{len(body)}B"
            time.sleep(min(2.0 * (attempt + 1), 6))
            continue
        if declared and len(body) < declared:
            note = (note + ";" if note else "") + f"short_{len(body)}/{declared}"
        return {"object_id": oid, "status": status, "reason": note,
                "data": body, "exp": exp}
    return {"object_id": oid, "status": "ERR", "reason": last_err or "unknown", "data": None, "exp": ""}

def _dest_for(o, args):
    """常规 <root>/<folder>/<name>；超过 240 字符回退到 <root>/_longpath 扁平文件。
    _longpath 内的文件名用完整 object_id 保证唯一（预览图与 PDF 共用 16 位前缀会撞）。"""
    folder, name = o["_folder"], o["_name"]
    dest_dir = os.path.join(args.out_root, folder)
    dest = os.path.join(dest_dir, name)
    if len(dest) > 240:
        dest_dir = os.path.join(args.out_root, "_longpath")
        uid = re.sub(r"[^0-9A-Za-z._-]", "_", o["object_id"])
        ext = os.path.splitext(name)[1] or os.path.splitext(o["object_id"])[1]
        dest = os.path.join(dest_dir, f"{uid[:150]}.{ext.lstrip('.')}")
    return dest_dir, dest


def process(o, rec, args, lock, counters):
    """落盘 + 校验计数。返回 (manifest_row, good)。"""
    kind = o["object_kind"]
    folder = o["_folder"]
    dest_dir, dest = _dest_for(o, args)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    row = {"object_id": o["object_id"], "media_id": o.get("media_id", ""),
           "media_title": o.get("media_title", ""), "object_kind": kind,
           "folder_path": o.get("folder_path", ""), "file_size": o.get("file_size") or "",
           "t_expires_utc": rec.get("exp", ""),
           "url": o["urls"][0] if o.get("urls") else ""}
    data = rec.get("data")
    if data is None:
        row.update(http_status=rec["status"], bytes=0, saved_path="",
                   md5_ok="", failure_reason=rec["reason"])
        with lock:
            counters["fail"] += 1
        return row, False
    ok, vreason = validate(o, data)
    if not ok:
        # 仍保存字节（内容价值 > 形式校验），按真实内容修正扩展名，标记 weak_validation 待复检
        real_ext = _sniff_ext(data)
        if real_ext and not dest.lower().endswith(real_ext):
            dest = dest + real_ext
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        tmp = dest + ".part"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, dest)
        row.update(http_status=str(rec["status"]), bytes=len(data), saved_path=dest,
                   md5_ok="", failure_reason=f"weak_validation:{vreason}",
                   url=o["urls"][0] if o.get("urls") else "")
        with lock:
            counters["weak"] += 1
            counters["bytes"] += len(data)
        return row, True
    if is_waf_page(data):
        row.update(http_status="WAF", bytes=len(data), saved_path="", md5_ok="",
                   failure_reason="waf_challenge_page")
        with lock:
            counters["fail"] += 1
        return row, False
    if os.path.exists(dest) and os.path.getsize(dest) == len(data) and not args.force:
        row.update(http_status="EXISTS", bytes=len(data), saved_path=dest,
                   md5_ok="skip_same_size", failure_reason=rec["reason"] or vreason or "")
        with lock:
            counters["skip"] += 1
        return row, True
    os.makedirs(dest_dir, exist_ok=True)
    tmp = dest + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, dest)
    row.update(http_status=str(rec["status"]), bytes=len(data), saved_path=dest,
               md5_ok="", failure_reason=rec["reason"] or vreason or "")
    with lock:
        counters["ok"] += 1
        counters["bytes"] += len(data)
    return row, True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--urls", default="signed_urls_refreshed.json")
    ap.add_argument("--out-root", default="full")
    ap.add_argument("--state", default=None, help="默认 <out-root>.state")
    ap.add_argument("--manifest", default=None, help="默认 <out-root>.manifest.csv")
    ap.add_argument("--retry", default=None, help="默认 <out-root>.retry.json")
    ap.add_argument("--workers", type=int, default=64)
    ap.add_argument("--vol-size", type=int, default=300)
    ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--only", choices=["md", "image", "media"], default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--order", choices=["orig", "size"], default="size")
    ap.add_argument("--jitter", type=float, default=0.0, help="每请求前随机延迟上限（秒）")
    args = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    for k in ("urls", "out_root", "state", "manifest", "retry"):
        v = getattr(args, k)
        if v and not os.path.isabs(v):
            setattr(args, k, os.path.join(here, v))
    if not args.state:
        args.state = args.out_root + ".state"
    if not args.manifest:
        args.manifest = args.out_root + ".manifest.csv"
    if not args.retry:
        args.retry = args.out_root + ".retry.json"
    os.makedirs(args.state, exist_ok=True)

    data = json.load(open(args.urls, encoding="utf-8"))
    jobs = build_jobs(data, args.only, args.limit, args.out_root)
    done = load_state(args.state)
    todo = [o for o in jobs if o["object_id"] not in done]
    if args.order == "size":
        def _sz(o):
            v = o.get("file_size")
            return int(v) if v is not None and str(v).isdigit() else 1 << 40
        todo.sort(key=_sz)          # 小文件先完成，大 PDF 收尾
    print(f"jobs={len(jobs)} done={len(done)} todo={len(todo)} workers={args.workers} order={args.order}")

    # manifest 先落全量骨架，边下边补
    mrow = {r["object_id"]: r for r in done.values()}
    mlock = threading.Lock()
    counters = {"ok": 0, "skip": 0, "fail": 0, "weak": 0, "bytes": 0}
    counters["bytes"] = sum(int(r.get("bytes") or 0) for r in done.values())

    def flush_manifest():
        tmp = args.manifest + ".part"
        with open(tmp, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=MANIFEST_FIELDS, extrasaction="ignore")
            w.writeheader()
            for o in jobs:
                r = mrow.get(o["object_id"])
                if r:
                    w.writerow(r)
                else:
                    w.writerow({"object_id": o["object_id"], "media_id": o.get("media_id", ""),
                                "media_title": o.get("media_title", ""),
                                "object_kind": o["object_kind"],
                                "folder_path": o["_folder"],
                                "file_size": o.get("file_size") or ""})
        os.replace(tmp, args.manifest)

    flush_manifest()

    if args.dry_run:
        for o in todo[:20]:
            print(o["_folder"] + "/" + o["_name"], o["object_kind"])
        return 0

    vol_rows = defaultdict(list)
    retry_items = []
    t0 = time.time()
    idx = 0
    vbuf = []           # 已攒但未落卷的 rows
    last_flush = time.time()

    def flush_vol():
        nonlocal vbuf
        if not vbuf:
            return
        vol = total_flushed[0] // args.vol_size
        vp = os.path.join(args.state, f"vol_{vol:03d}.json")
        base = []
        if os.path.exists(vp):
            try:
                base = json.load(open(vp, encoding="utf-8")).get("rows", [])
            except Exception:
                base = []
        json.dump({"vol": vol, "rows": base + vbuf, "updated_at": iso_now()},
                  open(vp, "w", encoding="utf-8"), ensure_ascii=False)
        total_flushed[0] += len(vbuf)
        vbuf = []

    total_flushed = [0]

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(fetch_one, o, args): o for o in todo}
        for fut in as_completed(futs):
            o = futs[fut]
            idx += 1
            try:
                rec = fut.result()
            except Exception as e:
                rec = {"object_id": o["object_id"], "status": "ERR",
                       "reason": f"{type(e).__name__}:{e}", "data": None, "exp": ""}
            try:
                row, good = process(o, rec, args, mlock, counters)
            except Exception as e:
                row = {"object_id": o["object_id"], "media_id": o.get("media_id", ""),
                       "media_title": o.get("media_title", ""), "object_kind": o["object_kind"],
                       "folder_path": o.get("folder_path", ""), "file_size": o.get("file_size") or "",
                       "saved_path": "", "http_status": "WRITE_ERR", "bytes": 0,
                       "md5_ok": "", "failure_reason": f"write:{type(e).__name__}:{e}"[:120],
                       "t_expires_utc": rec.get("exp", ""),
                       "url": o["urls"][0] if o.get("urls") else ""}
                good = False
                with mlock:
                    counters["fail"] += 1
            vbuf.append(row)
            mrow[o["object_id"]] = row
            if not good:
                retry_items.append({"object_id": o["object_id"],
                                    "media_id": o.get("media_id", ""),
                                    "media_title": o.get("media_title", ""),
                                    "folder_path": o["_folder"],
                                    "http_status": row.get("http_status"),
                                    "reason": row.get("failure_reason") or rec.get("reason"),
                                    "partial_bytes": row.get("bytes") or 0,
                                    "t_expires_utc": rec.get("exp", ""),
                                    "url": row.get("url", "")})
            # 每 400 条或 30 秒落一次卷 + 清单（不会因长尾而丢进度）
            if len(vbuf) >= args.vol_size or (time.time() - last_flush) >= 30:
                flush_vol()
                last_flush = time.time()
                flush_manifest()
                el = time.time() - t0
                rate = idx / el if el else 0
                print(f"  {idx}/{len(todo)} ok={counters['ok']} fail={counters['fail']} "
                      f"{counters['bytes']/1e6:.1f}MB {rate:.1f}/s", flush=True)
    flush_vol()
    flush_manifest()
    json.dump({"generated_at": iso_now(), "count": len(retry_items), "items": retry_items},
              open(args.retry, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    el = time.time() - t0
    print(f"\nSUMMARY jobs={len(jobs)} downloaded={counters['ok']} skipped={counters['skip']} "
          f"failed={counters['fail']} bytes={counters['bytes']} ({counters['bytes']/1e6:.1f}MB) "
          f"elapsed={el:.0f}s retry={len(retry_items)}")
    print(f"manifest={args.manifest}\nstate={args.state}\nretry={args.retry}")
    return 0 if counters["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
