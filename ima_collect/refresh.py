"""两段式刷新：
  段 A（网络）：遍历全部目录 + 每条媒体走一次加密 get_media，落 refresh_crawl.json
  段 B（离线）：合并 HAR 明文 + 本次结果，写 signed_urls_refreshed.json
"""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

from .paths import REFRESH_CRAWL, SIGNED_REFRESHED, SIGNED_URLS, INVENTORY

from . import api as A
from . import crypto as C

from .paths import KB_ID
KB = KB_ID
CRAWL = REFRESH_CRAWL
OUT = SIGNED_REFRESHED
MAX_ITEMS = 1500


def progress(msg):
    print(msg, flush=True)


class SecureClient:
    def __init__(self, session):
        self.s = session
        self.tok = session['IMA-TOKEN']
        self.cipher = C.ImaCipher()
        self.handshakes = 0

    def _raw_post(self, body_obj):
        headers, body = self.cipher.encrypt_request(json.dumps(body_obj, ensure_ascii=False))
        req = urllib.request.Request('https://ima.qq.com/cgi-bin/s/file_manager/get_media',
                                     data=body.encode(), method='POST')
        req.add_header('content-type', 'application/json')
        req.add_header('x-ima-cookie', A.cookie_string(self.s, self.tok))
        req.add_header('from_browser_ima', '1')
        req.add_header('x-ima-bkn', str(A.bkn(self.tok)))
        req.add_header('extension_version', '5.24.4')
        req.add_header('origin', 'chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi')
        req.add_header('user-agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                                     'AppleWebKit/537.36 (KHTML, like Gecko) '
                                     'Chrome/150.0.0.0 Safari/537.36 IMA/150.0.7871.5584')
        for k, v in headers.items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=30) as r:
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            raw = r.read()
        ctk, exp = hdrs.get('x-ima-ctk'), hdrs.get('x-ima-ctk-expire')
        if ctk and exp:
            self.cipher.set_token(ctk, exp)
        return json.loads(self.cipher.decrypt_response(raw.decode('ascii')), strict=False)

    def get_media(self, media_id, scene=4):
        body = {'knowledgeBaseId': KB, 'mediaId': media_id, 'scene': scene}
        try:
            return self._raw_post(body), None
        except urllib.error.HTTPError as e:
            ret = e.headers.get('Trpc-Func-Ret')
            if e.code == 403 and ret in (C.ERR_TOKEN_EXPIRE, C.ERR_CRYPTO_FAIL):
                self.cipher.clear()
                self.handshakes += 1
                try:
                    return self._raw_post(body), 'handshake-retry'
                except Exception as e2:
                    return None, f'retry-fail {type(e2).__name__} {e2}'
            return None, f'HTTP{e.code} ret={ret}'
        except Exception as e:
            return None, f'{type(e).__name__}: {e}'


def crawl_folders():
    folders = []
    seen = {KB}
    queue = [(KB, '')]
    pages = 0
    while queue and pages < 200:
        fid, path = queue.pop(0)
        cursor = ''
        while True:
            body = {'sort_type': 9, 'need_default_cover': True, 'knowledge_base_id': KB,
                    'cursor': cursor, 'limit': 50, 'version': '', 'ext_info': {}}
            if fid and fid != KB:
                body['folder_id'] = fid
            st, d = A.post('knowledge_tab_reader/get_knowledge_list', body)
            pages += 1
            if not d or d.get('code') != 0:
                progress(f'  list fail {fid} {d.get("code") if d else st}')
                break
            for it in d.get('knowledge_list') or []:
                mid = it.get('media_id') or ''
                if (it.get('media_type') == 99 or str(mid).startswith('folder_')) and mid not in seen:
                    seen.add(mid)
                    folders.append({'folder_id': mid, 'title': it.get('title'),
                                    'parent': it.get('parent_folder_id'),
                                    'path': (path + '/' + str(it.get('title'))).strip('/')})
                    queue.append((mid, (path + '/' + str(it.get('title'))).strip('/')))
            if d.get('is_end') or not d.get('next_cursor'):
                break
            cursor = d['next_cursor']
            time.sleep(0.2)
    return folders


def crawl_medias(folders):
    """遍历所有目录（含根）收集媒体条目，含 md5/raw_file_url/cover_urls。"""
    medias = []
    seen_ids = set()
    all_dirs = [(KB, '根目录')] + [(f['folder_id'], f['path']) for f in folders]
    for fid, path in all_dirs:
        cursor = ''
        while True:
            body = {'sort_type': 9, 'need_default_cover': True, 'knowledge_base_id': KB,
                    'cursor': cursor, 'limit': 50, 'version': '', 'ext_info': {}}
            if fid != KB:
                body['folder_id'] = fid
            st, d = A.post('knowledge_tab_reader/get_knowledge_list', body)
            if not d or d.get('code') != 0:
                break
            for it in d.get('knowledge_list') or []:
                mid = it.get('media_id') or ''
                if not mid or it.get('media_type') == 99 or str(mid).startswith('folder_'):
                    continue
                if mid in seen_ids:
                    continue
                seen_ids.add(mid)
                medias.append({
                    'media_id': mid,
                    'title': it.get('title') or '',
                    'media_type': it.get('media_type'),
                    'raw_file_url': it.get('raw_file_url') or '',
                    'cover_urls': it.get('cover_urls') or [],
                    'md5_sum': it.get('md5_sum') or '',
                    'parent_folder_id': it.get('parent_folder_id') or '',
                    'folder_path': path,
                    'file_size': it.get('file_size') or '',
                    'word_count': it.get('word_count') or 0,
                })
                if len(medias) >= MAX_ITEMS:
                    progress(f'  达到 MAX_ITEMS={MAX_ITEMS}，截断')
                    return medias
            if d.get('is_end') or not d.get('next_cursor'):
                break
            cursor = d['next_cursor']
            time.sleep(0.2)
    return medias


def phase_a():
    session = A.load_session()
    st, d = A.post('knowledge_tab_reader/get_knowledge_list',
                   {'sort_type': 9, 'need_default_cover': True, 'knowledge_base_id': KB,
                    'cursor': '', 'limit': 50, 'version': '', 'ext_info': {}})
    if not d or d.get('code') != 0:
        raise SystemExit(f'session 无效 code={d.get("code") if d else st}')
    kbname = next((c.get('name') for c in d.get('current_path') or []
                   if c.get('folder_id') == KB), '')
    progress(f'KB: {kbname} {KB}')

    t0 = time.time()
    folders = crawl_folders()
    progress(f'目录 {len(folders)} 个（{round(time.time()-t0,1)}s）')

    t1 = time.time()
    medias = crawl_medias(folders)
    progress(f'媒体 {len(medias)} 条（{round(time.time()-t1,1)}s）')

    import threading
    from concurrent.futures import ThreadPoolExecutor, as_completed

    WORKERS = 6
    lock = threading.Lock()
    results = [None] * len(medias)
    stats = {'ok': 0, 'fail': 0, 'done': 0}
    local = threading.local()

    def worker_task(idx, m):
        if not hasattr(local, 'client'):
            local.client = SecureClient(session)
        obj, err = local.client.get_media(m['media_id'])
        rec = dict(m)
        if obj is None:
            rec['error'] = err
        else:
            ju = obj.get('jump_url_info') or {}
            rec['jump_url_info'] = ju
            rec['jump_url'] = ju.get('url') or obj.get('jump_url') or ''
            rec['decrypted_flat'] = {
                'action': obj.get('action'), 'toast_text': obj.get('toast_text'),
                'file_size': obj.get('file_size'), 'content_type': obj.get('content_type'),
                'word_count': obj.get('word_count'), 'source_path': obj.get('source_path'),
                'media_type': obj.get('media_type'), 'access_status': ju.get('access_status'),
                'title': obj.get('title'),
            }
        results[idx] = rec
        with lock:
            stats['done'] += 1
            stats['ok' if obj is not None else 'fail'] += 1
            n = stats['done']
            if n % 50 == 0:
                progress(f'  [{n}/{len(medias)}] ok={stats["ok"]} fail={stats["fail"]}')
                json.dump({'_partial': True, 'done': n, 'medias_total': len(medias),
                           'results': [r for r in results if r], 'folders': folders},
                          open(CRAWL + '.part', 'w', encoding='utf8'), ensure_ascii=False)
        return obj is not None

    t1 = time.time()
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = [ex.submit(worker_task, i, m) for i, m in enumerate(medias)]
        for f in as_completed(futs):
            f.result()
    progress(f'解密完成 {round(time.time()-t1,1)}s ok={stats["ok"]} fail={stats["fail"]}')

    ok, fail = stats['ok'], stats['fail']
    results = [r for r in results if r is not None]

    json.dump({
        'schema': 1,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'knowledge_base_id': KB, 'knowledge_base_name': kbname,
        'session_token_len': len(session['IMA-TOKEN']),
        'folders': folders, 'medias': results,
        'stats': {'medias': len(medias), 'ok': ok, 'fail': fail,
                  'handshake_retries': 0,
                  'elapsed_s': round(time.time() - t0, 1)},
    }, open(CRAWL, 'w', encoding='utf8'), ensure_ascii=False, indent=1)
    progress(f'段 A 完成 -> {CRAWL}  ok={ok} fail={fail} 重握手={client.handshakes}')


def parse_url(url, source_label, media=None, object_kind=None):
    import urllib.parse
    u = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qs(u.query)
    t_raw = q.get('t', [''])[0]
    try:
        t_unix = int(t_raw, 16)
    except Exception:
        t_unix = 0
    path = u.path
    if object_kind is None:
        object_kind = 'md_fulltext' if path.endswith('.md') else 'image'
    oid = os.path.basename(path)
    return {
        'url': url, 'host': u.netloc, 'path': path, 'object_id': oid,
        'object_kind': object_kind,
        'params': {k: (v[0] if v else '') for k, v in q.items()},
        'sign': q.get('sign', [''])[0], 't_raw': t_raw, 't_unix': t_unix,
        'expires_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t_unix)) if t_unix else '',
        'media_id': (media or {}).get('media_id', ''),
        'media_title': (media or {}).get('title', ''),
        'raw_file_md5_sum': (media or {}).get('md5_sum', ''),
        'source_label': source_label,
    }


def phase_b():
    crawl = json.load(open(CRAWL, encoding='utf8'))
    medias = crawl['medias']

    fresh_items = []
    for m in medias:
        url = m.get('jump_url') or ''
        if url:
            fresh_items.append(parse_url(
                url, '加密解密', m,
                'md_fulltext' if url.split('?')[0].endswith('.md') else 'image'))

    refresh_items = []
    for m in medias:
        for cu in m.get('cover_urls') or []:
            if 'skb.ima.myqcloud.com' in cu and 'sign=' in cu:
                refresh_items.append(parse_url(cu, '会话刷新', m, 'image'))

    har_items = []
    hp = SIGNED_URLS
    if os.path.exists(hp):
        for it in json.load(open(hp, encoding='utf8')).get('items') or []:
            it2 = dict(it)
            it2['source_label'] = 'HAR 明文'
            har_items.append(it2)

    all_items = har_items + fresh_items + refresh_items
    best = {}
    for it in all_items:
        key = it['url']
        if key not in best or (it.get('t_unix') or 0) > (best[key].get('t_unix') or 0):
            best[key] = it
    items = sorted(best.values(), key=lambda x: (x.get('t_unix') or 0), reverse=True)

    objs = {}
    if os.path.exists(hp):
        for o in json.load(open(hp, encoding='utf8')).get('objects') or []:
            objs[o.get('media_id') or o.get('object_id')] = o
    for m in medias:
        raw = m.get('raw_file_url') or ''
        oid = os.path.basename(raw) or m['media_id']
        objs[oid] = {
            'object_id': oid,
            'media_id': m['media_id'], 'media_title': m['title'],
            'raw_file_md5_sum': m.get('md5_sum', ''),
            'object_kind': 'md_fulltext' if raw.endswith('.md') else 'media',
            'path': '/' + raw if raw else '',
            'folder_path': m.get('folder_path', ''),
            'file_size': str(m.get('file_size') or ''),
            'word_count': m.get('word_count') or 0,
        }
        # 封面图也登记为 object，便于 fetcher 落图
        for cu in m.get('cover_urls') or []:
            if 'skb.ima.myqcloud.com' not in cu:
                continue
            from urllib.parse import urlparse
            img_id = os.path.basename(urlparse(cu).path)
            if img_id and img_id not in objs:
                objs[img_id] = {
                    'object_id': img_id, 'media_id': m['media_id'],
                    'media_title': m['title'], 'raw_file_md5_sum': '',
                    'object_kind': 'image',
                    'path': urlparse(cu).path,
                    'folder_path': m.get('folder_path', ''),
                }

    # items 里出现但 objects 缺失的，反向补一个 object（HAR 遗留变体）
    for it in items:
        if it['object_id'] not in objs:
            objs[it['object_id']] = {
                'object_id': it['object_id'], 'media_id': it.get('media_id', ''),
                'media_title': it.get('media_title', ''), 'raw_file_md5_sum': '',
                'object_kind': it.get('object_kind', 'media'),
                'path': it.get('path', ''), 'folder_path': '',
            }

    # 回填 objects[].urls（fetch_har.py 的 pick_urls 只用 items，但保持 schema 一致）
    from collections import defaultdict
    by_oid = defaultdict(list)
    for it in items:
        by_oid[it['object_id']].append(it['url'])
    for o in objs.values():
        o['urls'] = by_oid.get(o['object_id'], [])

    now = time.time()
    out = {
        'schema': 1,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'source_har': 'galileotelemetry.tencent.com_2026_11_29_06_51_29.har',
        'refresh': {
            'knowledge_base_id': crawl['knowledge_base_id'],
            'knowledge_base_name': crawl['knowledge_base_name'],
            'session_token_len': crawl['session_token_len'],
            'folders_crawled': len(crawl['folders']),
            'medias_seen': len(medias),
            'decrypt_ok': crawl['stats']['ok'],
            'decrypt_fail': crawl['stats']['fail'],
            'handshake_retries': crawl['stats']['handshake_retries'],
            'elapsed_s': crawl['stats']['elapsed_s'],
        },
        'folders': crawl['folders'],
        'objects': sorted(objs.values(), key=lambda o: (o.get('media_title') or '')),
        'items': items,
        'counts': {
            'objects': len(objs),
            'items': len(items),
            'by_source': {k: sum(1 for i in items if i.get('source_label') == k)
                          for k in ('HAR 明文', '加密解密', '会话刷新')},
            'valid_now': sum(1 for i in items if (i.get('t_unix') or 0) > now),
        },
        'excluded_non_skb': [],
    }
    json.dump(out, open(OUT, 'w', encoding='utf8'), ensure_ascii=False, indent=1)
    progress(f'段 B 完成 -> {OUT}')
    progress(json.dumps(out['counts'], ensure_ascii=False))


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('phase', nargs='?', default='all', choices=('a', 'b', 'all'))
    args = ap.parse_args(argv)
    if args.phase in ('a', 'all'):
        phase_a()
    if args.phase in ('b', 'all'):
        phase_b()


if __name__ == '__main__':
    main()
