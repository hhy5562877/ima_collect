#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
fetch_har.py — 按 signed_urls.json 落地 skb.ima.myqcloud.com 签名对象。

设计约束：
  * 不改动查询串（sign/t 原样保留），Range 只用 HTTP 头。
  * 每个 object_id 只下一次：取 t 最大（最晚过期）的 URL；失败再依次降级其余变体。
  * 已存在的非空文件不覆盖。
  * 206 / 长度偏短：先不带 Range 重发；仍 206 则按 Content-Range 分段拼接。
  * .md 校验 YAML frontmatter + 标题字段；.jpg 校验魔数（严格 FFD8FF，另记 PNG 兼容态）。
  * 失败条目写 retry_queue.json，全部尝试写 download_log.csv。

用法：
    python fetch_har.py [--urls signed_urls.json] [--out docs]
                         [--log download_log.csv] [--retry retry_queue.json]
                         [--timeout 30] [--retries 2] [--only md|image]
"""
import argparse
import base64
import csv
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import requests

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/150.0.0.0 Safari/537.36"
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

LOG_FIELDS = ["url", "media_id", "media_title", "http_status",
              "bytes", "saved_path", "failure_reason", "t_expires_utc"]


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_name(title):
    """media_title 解码后作文件名；去掉路径分隔符等非法字符。"""
    name = re.sub(r'[/\\:*?"<>|\r\n\t]', "_", title).strip()
    name = re.sub(r"_+", "_", name)
    return name[:180] or "unnamed"


def pick_urls(obj, items):
    """同一 object 的所有签名 URL 变体，按 t_unix 降序（最晚过期优先）。"""
    out = [it for it in items if it["object_id"] == obj["object_id"]]
    out.sort(key=lambda it: it.get("t_unix") or 0, reverse=True)
    return out


def load_tasks(urls_path, only=None):
    data = json.load(open(urls_path, encoding="utf-8"))
    items = data["items"]
    tasks = []
    for o in data["objects"]:
        oid = o["object_id"]
        if only == "md" and not oid.endswith(".md"):
            continue
        if only == "image" and oid.endswith(".md"):
            continue
        variants = pick_urls(o, items)
        if variants:
            tasks.append({"object": o, "variants": variants})
    tasks.sort(key=lambda t: (0 if t["object"]["object_kind"] == "md_fulltext" else 1,
                              t["object"]["object_id"]))
    return tasks


def get_no_range(sess, url, timeout, retries=2):
    """不带 Range 的 GET；网络异常重试。返回 (resp_or_None, err)。"""
    last = None
    for i in range(retries + 1):
        try:
            r = sess.get(url, timeout=timeout, allow_redirects=True)
            return r, None
        except requests.RequestException as e:
            last = f"{type(e).__name__}: {e}"
            time.sleep(min(1.5 * (i + 1), 5))
    return None, last


def parse_content_range(v):
    """'bytes 0-1023/13533' -> (0, 1023, 13533)；不完整返回 None。"""
    if not v:
        return None
    m = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", v.strip())
    if not m:
        return None
    total = None if m.group(3) == "*" else int(m.group(3))
    return int(m.group(1)), int(m.group(2)), total


def fetch_segmented(sess, url, timeout, first_resp, expected):
    """首包 206 后按 Content-Range 分段拼接，返回 (bytes, status, note)。"""
    cr = parse_content_range(first_resp.headers.get("Content-Range"))
    total = (cr[2] if cr else None) or expected
    if not total:
        cr2 = parse_content_range(first_resp.headers.get("Content-Range"))
        if not cr2:
            return first_resp.content, first_resp.status_code, "206_no_content_range_partial_only"
        total = cr2[2]
    buf = bytearray()
    rng = first_resp.headers.get("Content-Range")
    if rng and cr:
        buf.extend(first_resp.content)  # 首段（可能是 0-1023，也可能从中间开始，按已有段处理）
        start = cr[1] + 1
    else:
        buf.extend(first_resp.content)
        start = len(buf)
    chunk = 1 << 20
    while start < total:
        end = min(start + chunk - 1, total - 1)
        r = sess.get(url, timeout=timeout, headers={"Range": f"bytes={start}-{end}"})
        if r.status_code not in (200, 206) or not r.content:
            return bytes(buf), r.status_code, f"segment_abort_at_{start}"
        buf.extend(r.content)
        start += len(r.content)
        if r.status_code == 200 and len(r.content) >= total:
            break
    return bytes(buf), 206, f"segmented_concat_{len(buf)}B"


def validate(kind, data):
    """返回 (ok, reason)。"""
    if kind == "md":
        if not data:
            return False, "empty_body"
        head = data[:4096].decode("utf-8", "ignore")
        if not head.startswith("---"):
            return False, "no_yaml_frontmatter"
        end = head.find("\n---", 3)
        if end < 0:
            return False, "frontmatter_unclosed"
        fm = head[3:end]
        if not re.search(r"^(标题|title)\s*:", fm, re.M):
            return False, "no_title_field"
        return True, ""
    # image
    if data.startswith(JPEG_MAGIC):
        return True, ""
    if data.startswith(PNG_MAGIC):
        return True, "png_magic_not_jpeg"
    return False, f"bad_magic_{data[:8].hex()}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--urls", default="signed_urls.json")
    ap.add_argument("--out", default="docs")
    ap.add_argument("--log", default="download_log.csv")
    ap.add_argument("--retry", default="retry_queue.json")
    ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--only", choices=["md", "image"], default=None)
    ap.add_argument("--force", action="store_true", help="覆盖已有非空文件（默认不覆盖）")
    args = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    urls_path = args.urls if os.path.isabs(args.urls) else os.path.join(here, args.urls)
    out_dir = args.out if os.path.isabs(args.out) else os.path.join(here, args.out)
    log_path = args.log if os.path.isabs(args.log) else os.path.join(here, args.log)
    retry_path = args.retry if os.path.isabs(args.retry) else os.path.join(here, args.retry)
    os.makedirs(out_dir, exist_ok=True)

    tasks = load_tasks(urls_path, args.only)
    sess = requests.Session()
    sess.headers.update({"User-Agent": UA, "Accept": "*/*"})
    sess.max_redirects = 5

    rows, retry, stats = [], [], {"ok": 0, "fail": 0, "skip": 0, "bytes": 0}
    for t in tasks:
        obj = t["object"]
        oid, kind = obj["object_id"], obj["object_kind"]
        title = obj.get("media_title") or oid
        fname = safe_name(title) if kind == "md_fulltext" else safe_name(oid)
        dest = os.path.join(out_dir, fname)
        expected = max((it.get("bytes_in_har") or 0) for it in t["variants"])

        if (not args.force) and os.path.exists(dest) and os.path.getsize(dest) > 0:
            data = open(dest, "rb").read()
            ok, vreason = validate("md" if kind == "md_fulltext" else "img", data)
            if ok:
                rows.append([t["variants"][0]["url"], obj.get("media_id", ""), title,
                             "EXISTS", len(data), dest, "existing_nonempty_not_overwritten", ""])
                stats["skip"] += 1
                stats["bytes"] += len(data)
                print(f"[skip] {fname} exists {len(data)}B")
                continue

        last_err, final = None, None
        for vi, variant in enumerate(t["variants"]):
            url = variant["url"]
            exp = variant.get("expires_utc", "")
            r, nerr = get_no_range(sess, url, args.timeout, args.retries)
            if r is None:
                last_err = nerr
                final = {"url": url, "status": "ERR", "bytes": 0, "reason": nerr,
                         "exp": exp, "data": None}
                continue
            status, body = r.status_code, r.content
            note = ""
            clen = r.headers.get("Content-Length")
            short = expected and clen and clen.isdigit() and int(clen) < expected
            if status == 206 or short or (expected and len(body) < expected and status == 200):
                # 阶段1：确认没有带 Range 再取一次（服务端/缓存强制 206 的情况）
                r2, e2 = get_no_range(sess, url, args.timeout, args.retries)
                if r2 is not None and r2.status_code == 200 and \
                        (not expected or len(r2.content) >= expected or not r2.headers.get("Content-Range")):
                    status, body = 200, r2.content
                    note = "retry_no_range_full"
                    if expected and len(body) < expected:
                        note += f"_short_{len(body)}/{expected}"
                else:
                    rr = r2 if r2 is not None else r
                    body, status, note = fetch_segmented(sess, url, args.timeout, rr, expected)
            if status == 200 and expected and len(body) < expected:
                note = (note + "; " if note else "") + f"short_body_{len(body)}/{expected}"
            if status not in (200, 206):
                last_err = f"http_{status}"
                final = {"url": url, "status": status, "bytes": len(body),
                         "reason": last_err, "exp": exp, "data": None}
                continue
            final = {"url": url, "status": status, "bytes": len(body),
                     "reason": note, "exp": exp, "data": body}
            break  # 拿到 2xx 就停（含 206 拼接完成）
        else:
            pass

        if final is None or final["data"] is None:
            rows.append([final["url"] if final else t["variants"][0]["url"],
                         obj.get("media_id", ""), title,
                         final["status"] if final else "ERR", 0, "", last_err or "unknown", ""])
            retry.append({"object_id": oid, "media_id": obj.get("media_id", ""),
                          "media_title": title, "url": final["url"] if final else t["variants"][0]["url"],
                          "http_status": final["status"] if final else "ERR",
                          "attempts": len(t["variants"]), "reason": last_err or "unknown",
                          "t_expires_utc": final["exp"] if final else ""})
            stats["fail"] += 1
            print(f"[FAIL] {fname}: {last_err}")
            continue

        data = final["data"]
        kind_v = "md" if kind == "md_fulltext" else "img"
        ok, vreason = validate(kind_v, data)
        if not ok:
            rows.append([final["url"], obj.get("media_id", ""), title, final["status"],
                         len(data), "", vreason, final["exp"]])
            retry.append({"object_id": oid, "media_id": obj.get("media_id", ""),
                          "media_title": title, "url": final["url"],
                          "http_status": final["status"], "attempts": 1,
                          "reason": vreason, "t_expires_utc": final["exp"],
                          "partial_bytes": len(data)})
            stats["fail"] += 1
            print(f"[FAIL] {fname}: validate {vreason} ({len(data)}B)")
            continue

        tmp = dest + ".part"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, dest)
        reason = final["reason"] or vreason or ""
        rows.append([final["url"], obj.get("media_id", ""), title, final["status"],
                     len(data), dest, reason, final["exp"]])
        stats["ok"] += 1
        stats["bytes"] += len(data)
        print(f"[ok] {fname} status={final['status']} {len(data)}B {reason}")

    with open(log_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(LOG_FIELDS)
        w.writerows(rows)
    with open(retry_path, "w", encoding="utf-8") as f:
        json.dump({"generated_at": iso(time.time()), "count": len(retry),
                   "items": retry}, f, ensure_ascii=False, indent=1)

    print(f"\nSUMMARY ok={stats['ok']} skip={stats['skip']} fail={stats['fail']} "
          f"bytes={stats['bytes']} retry={len(retry)} -> {out_dir}")
    return 0 if stats["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
