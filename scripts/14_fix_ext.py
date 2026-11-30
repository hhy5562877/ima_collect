"""修正 full/ 内二进制文件被错误延用标题扩展名的问题，并回写 manifest。

用法：
  python fix_ext.py --dry     # 只打印计划
  python fix_ext.py --apply   # 实际改名 + 回写 full.manifest.csv
"""
import csv
import os
import sys
import collections

BASE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(BASE, "full.manifest.csv")


def sniff(path):
    """返回真实扩展名。OOXML（docx/xlsx/pptx）都是 zip 容器，需要看内部结构。"""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        return None
    if head.lstrip()[:15].lower().startswith(b"<!doctype html") or head.lstrip()[:6].lower().startswith(b"<html"):
        return ".html"
    if head.startswith(b"\x89PNG"):
        return ".png"
    if head.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if head.startswith(b"GIF8"):
        return ".gif"
    if head.startswith(b"RIFF") and b"WEBP" in head:
        return ".webp"
    if head.startswith(b"%PDF"):
        return ".pdf"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return sniff_ole(path)
    return None


def sniff_ole(path):
    """OLE2 复合文档：按流目录区分 doc / xls / ppt。"""
    try:
        data = open(path, "rb").read(4096)
    except OSError:
        return ".doc"
    if b"W\x00o\x00r\x00k\x00b\x00o\x00o\x00k" in data or b"B\x00o\x00o\x00k" in data:
        return ".xls"
    if b"P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t" in data:
        return ".ppt"
    return ".doc"


def sniff_ooxml(path):
    import zipfile
    try:
        names = set(zipfile.ZipFile(path).namelist())
    except Exception:
        return ".zip"
    if any(n.startswith("word/") for n in names):
        return ".docx"
    if any(n.startswith("xl/") for n in names):
        return ".xlsx"
    if any(n.startswith("ppt/") for n in names):
        return ".pptx"
    return ".zip"


def is_binary(path):
    return sniff(path) is not None


def build_plan(rows):
    plan, missing = [], []
    for r in rows:
        p = r["saved_path"].replace("\\", "/")
        if not os.path.exists(p):
            missing.append(p)
            continue
        actual = sniff(p)
        if actual is None:
            continue
        ext = os.path.splitext(p)[1].lower()
        if ext != actual:
            plan.append({"row": r, "path": p, "old_ext": ext, "new_ext": actual})
    return plan, missing


def resolve_targets(plan):
    """同名冲突时加 object_id 前缀，保证唯一。"""
    targets, used = [], set()
    for item in plan:
        p, actual, r = item["path"], item["new_ext"], item["row"]
        base = p[: len(p) - len(item["old_ext"])] if item["old_ext"] else p
        cand = base + actual
        if cand in used or os.path.exists(cand):
            d = os.path.dirname(p)
            oid = r["object_id"][:24]
            cand = os.path.join(d, oid + "_" + os.path.basename(base) + actual)
        used.add(cand)
        item["target"] = cand
    return plan


def main():
    with open(MANIFEST, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    fields = list(rows[0].keys()) if rows else []

    plan, missing = build_plan(rows)
    plan = resolve_targets(plan)

    kinds = collections.Counter((i["row"]["object_kind"], i["old_ext"], i["new_ext"]) for i in plan)
    print("manifest rows:", len(rows))
    print("missing on disk:", len(missing))
    print("rename count:", len(plan))
    for k, v in kinds.most_common():
        print("  %5d  kind=%-12s %s -> %s" % (v, k[0], k[1] or "(none)", k[2]))

    if "--apply" not in sys.argv:
        for i in plan[:4]:
            print("  e.g:", os.path.basename(i["path"]), "->", os.path.basename(i["target"]))
        print("dry run; pass --apply to execute")
        return

    renamed = 0
    for i in plan:
        os.rename(i["path"], i["target"])
        i["row"]["saved_path"] = i["target"].replace("/", "\\")
        renamed += 1

    with open(MANIFEST, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print("renamed:", renamed)
    print("manifest rewritten:", MANIFEST)


if __name__ == "__main__":
    main()
