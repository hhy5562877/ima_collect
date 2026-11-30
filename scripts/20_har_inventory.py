#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Parse Reqable HAR -> structured artifacts (read-only on the HAR).

Outputs in this directory:
  inventory.json        69 entries, full headers/bodies + integrity flags
  signed_urls.json      every skb.ima.myqcloud.com signed URL + expiry
  auth_replay.json      restored headers/cookies/bkn + replay targets
  encrypted_sample.json s/file_manager/get_media ciphertext sample (entry 43)
  replay_curl.sh        credential-free replay script (reads auth_replay.json)
"""
import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qsl

from ima_collect.paths import HAR_DIR as ROOT, REPO_ROOT as _REPO
HERE = ROOT
HAR_IN = os.path.join(_REPO, 'data', 'har')
HAR = os.path.join(ROOT, 'galileotelemetry.tencent.com_2026_11_29_06_51_29.har')

BUILD_TS = datetime.now(timezone.utc)


def utc(ts_unix):
    return datetime.fromtimestamp(ts_unix, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def hm(headers):
    return {h['name'].lower(): h['value'] for h in headers}


def t_unix(t_hex):
    return int(t_hex, 16)


def endpoint_group(method, url):
    p = urlparse(url)
    host, path = p.netloc, p.path
    if host == 'ima.qq.com':
        return path.split('/cgi-bin/', 1)[-1]
    if host == 'galileotelemetry.tencent.com':
        return 'galileo' + path
    if host == 'skb.ima.myqcloud.com':
        return 'COS:md_fulltext' if path.endswith('.md') else 'COS:image'
    if method == 'CONNECT':
        return 'proxy:CONNECT'
    return host + path


def parse_cookie(cookie):
    out = {}
    for part in cookie.split(';'):
        part = part.strip()
        if not part:
            continue
        if '=' in part:
            k, v = part.split('=', 1)
            out[k] = v
    return out


def load_har():
    with open(HAR, encoding='utf8') as f:
        return json.load(f)


def build_inventory(har):
    entries = har['log']['entries']
    groups = {}
    items = []
    truncated_har = []
    range_partial = []
    req_body_mismatch = []
    cookie_map = {}       # exact cookie string -> [idx]
    extver_map = {}       # extension_version -> [idx]
    origin_map = {}       # origin -> [idx]
    ua = None

    for idx, e in enumerate(entries):
        req, resp = e['request'], e['response']
        url = req['url']
        p = urlparse(url)
        group = endpoint_group(req['method'], url)
        groups[group] = groups.get(group, 0) + 1

        req_hm = hm(req['headers'])
        resp_hm = hm(resp['headers'])
        post = req.get('postData')
        post_info = None
        if post:
            t = post.get('text')
            byte_len = len(t.encode('utf8')) if isinstance(t, str) else 0
            post_info = {
                'mimeType': post.get('mimeType'),
                'text': t,
                'text_len_chars': len(t) if isinstance(t, str) else 0,
                'byte_len': byte_len,
                'bodySize': req.get('bodySize'),
                'matches_bodySize': req.get('bodySize') == byte_len,
                'params': post.get('params'),
            }
            if req.get('bodySize') is not None and req.get('bodySize') != byte_len:
                req_body_mismatch.append(idx)

        c = resp.get('content') or {}
        text = c.get('text')
        enc = c.get('encoding')
        size = c.get('size')
        decoded_len = None
        sha256 = None
        is_b64 = enc == 'base64'
        if text is not None and text != '':
            raw = base64.b64decode(text) if is_b64 else text.encode('utf8')
            decoded_len = len(raw)
            sha256 = hashlib.sha256(raw).hexdigest()

        size_matches = None
        if decoded_len is not None and size is not None:
            size_matches = decoded_len == size

        cr = resp_hm.get('content-range', '')
        m = re.match(r'bytes\s+(\d+)-(\d+)/(\d+)', cr)
        object_total = int(m.group(3)) if m else None
        captured = decoded_len
        partial_by_range = bool(object_total and captured and captured < object_total)

        truncated = bool(size_matches is False)
        reason = None
        if truncated:
            reason = 'HAR content.text shorter than content.size (decoded=%s < size=%s)' % (decoded_len, size)
            truncated_har.append(idx)
        elif partial_by_range:
            reason = 'HTTP Range/206: captured %s of %s bytes; HAR itself is complete for the requested range' % (captured, object_total)
            range_partial.append(idx)
        elif text is not None and decoded_len is not None and decoded_len != len(text):
            reason = 'char_length(%d) < utf8_bytes(%d): CJK multibyte, not truncation' % (len(text), decoded_len)

        items.append({
            'index': idx,
            'har_uid': e.get('_uid'),
            'startedDateTime': e.get('startedDateTime'),
            'time_ms': e.get('time'),
            'method': req['method'],
            'url': url,
            'host': p.netloc,
            'path': p.path,
            'raw_query': p.query,
            'query': parse_qsl(p.query, keep_blank_values=True),
            'endpoint_group': group,
            'httpVersion': req.get('httpVersion'),
            'serverIPAddress': e.get('serverIPAddress'),
            'status': resp.get('status'),
            'statusText': resp.get('statusText'),
            'redirectURL': resp.get('redirectURL'),
            'request': {
                'headers': req['headers'],
                'headers_map': req_hm,
                'headersSize': req.get('headersSize'),
                'bodySize': req.get('bodySize'),
                'postData': post_info,
                'cookie_header': req_hm.get('cookie'),
            },
            'response': {
                'headers': resp['headers'],
                'headers_map': resp_hm,
                'headersSize': resp.get('headersSize'),
                'bodySize': resp.get('bodySize'),
                'content': {
                    'mimeType': c.get('mimeType'),
                    'encoding': enc,
                    'size': size,
                    'text': text,
                    'text_len_chars': len(text) if isinstance(text, str) else 0,
                    'decoded_byte_len': decoded_len,
                    'sha256': sha256,
                    'base64': is_b64,
                    'size_matches_decoded': size_matches,
                    'truncated_in_har': truncated,
                    'truncation_note': reason,
                    'content_range': resp_hm.get('content-range'),
                    'object_total_bytes': object_total,
                },
            },
        })

        ck = req_hm.get('x-ima-cookie')
        if ck:
            cookie_map.setdefault(ck, []).append(idx)
        ev = req_hm.get('extension_version')
        if ev is not None:
            extver_map.setdefault(ev, []).append(idx)
        og = req_hm.get('origin')
        if og:
            origin_map.setdefault(og, []).append(idx)
        if ua is None and req_hm.get('user-agent'):
            ua = req_hm['user-agent']

    inventory = {
        'schema': 1,
        'generated_at': BUILD_TS.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'source_har': os.path.basename(HAR),
        'har_creator': har['log'].get('creator'),
        'capture_window': {
            'start': min(e['startedDateTime'] for e in entries),
            'end': max(e['startedDateTime'] for e in entries),
        },
        'summary': {
            'entries': len(entries),
            'by_host': {h: sum(1 for e in entries if urlparse(e['request']['url']).netloc == h)
                        for h in sorted({urlparse(e['request']['url']).netloc for e in entries})},
            'by_group': dict(sorted(groups.items())),
            'request_bodies_complete': not req_body_mismatch,
            'request_body_mismatch_entries': req_body_mismatch,
            'response_truncated_in_har': truncated_har,
            'response_partial_by_range': range_partial,
            'response_size_note': 'size = decoded byte length; text_len_chars 为字符数，CJK 文本会小于字节数，非截断',
        },
        'auth_variant_index': {
            'cookie_strings': {('variant-%d' % i): {'entries': v, 'chars': len(k)}
                               for i, (k, v) in enumerate(cookie_map.items())},
            'extension_version': extver_map,
            'origin': origin_map,
            'user_agent': ua,
        },
        'entries': items,
    }
    return inventory, cookie_map, extver_map, origin_map, ua


def build_signed(har):
    entries = har['log']['entries']
    by_url = {}
    found = []
    for idx, e in enumerate(entries):
        p = urlparse(e['request']['url'])
        if p.netloc != 'skb.ima.myqcloud.com':
            continue
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        url = e['request']['url']
        rec = by_url.setdefault(url, {
            'url': url,
            'host': p.netloc,
            'path': p.path,
            'object_id': p.path.rsplit('/', 1)[-1],
            'object_kind': 'md_fulltext' if p.path.endswith('.md') else 'image',
            'params': q,
            'sign': q.get('sign'),
            't_raw': q.get('t'),
            't_unix': t_unix(q['t']) if q.get('t') else None,
            'media_id': q.get('media_id'),
            'media_title': q.get('media_title'),
            'sources': [],
        })
        rec['sources'].append({
            'type': 'har_entry',
            'index': idx,
            'method': e['request']['method'],
            'status': e['response']['status'],
            'response_bytes': (e['response'].get('content') or {}).get('size'),
            'content_type': (e['response'].get('content') or {}).get('mimeType'),
        })
        if e['response'].get('content', {}).get('text'):
            rec['fetched'] = True
            rec['bytes_in_har'] = (e['response']['content'].get('size'))
            rec['base64_in_har'] = e['response']['content'].get('encoding') == 'base64'

    # embedded URLs: walk parsed JSON trees (handles \u0026 escaping correctly)
    titles = {}
    for idx, e in enumerate(entries):
        raw = e['response'].get('content', {}).get('text') or ''
        if 'skb.ima.myqcloud.com' not in raw:
            continue
        try:
            tree = json.loads(raw)
        except Exception:
            continue
        stack = [tree]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if isinstance(node.get('title'), str) and isinstance(node.get('media_id'), str):
                    for key in ('cover_urls', 'cover_url'):
                        cov = node.get(key) or []
                        if isinstance(cov, str):
                            cov = [cov]
                        for u in cov:
                            if 'skb.ima.myqcloud.com' not in u:
                                continue
                            oid = urlparse(u).path.rsplit('/', 1)[-1]
                            titles.setdefault(oid, (node.get('title'), node.get('media_id')))
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, str) and 'skb.ima.myqcloud.com' in node:
                found.append((idx, node))

    for idx, u in found:
        p = urlparse(u)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        if 'sign' not in q or 't' not in q:
            continue
        if u in by_url:
            by_url[u]['sources'].append({'type': 'embedded', 'entry': idx})
            continue
        oid = p.path.rsplit('/', 1)[-1]
        by_url[u] = {
            'url': u,
            'host': p.netloc,
            'path': p.path,
            'object_id': oid,
            'object_kind': 'md_fulltext' if p.path.endswith('.md') else 'image',
            'params': q,
            'sign': q.get('sign'),
            't_raw': q.get('t'),
            't_unix': t_unix(q['t']),
            'media_id': q.get('media_id') or (titles.get(oid) or (None, None))[1],
            'media_title': q.get('media_title') or (titles.get(oid) or (None, None))[0],
            'fetched': False,
            'sources': [{'type': 'embedded', 'entry': idx}],
        }

    # backfill titles for records created before the JSON-tree walk
    for r in by_url.values():
        if not r.get('media_title') and r['object_id'] in titles:
            r['media_title'], r['media_id'] = titles[r['object_id']]

    items = sorted(by_url.values(), key=lambda r: (r['object_kind'], r['object_id'], r['t_unix']))
    for r in items:
        r['expires_utc'] = utc(r['t_unix'])
        r['valid_now'] = BUILD_TS.timestamp() < r['t_unix']
        r['expires_in_seconds_at_build'] = int(r['t_unix'] - BUILD_TS.timestamp())
        r['t_note'] = 't is lowercase hex of unix seconds (expiry)'

    # attach md5_sum from knowledge_list for cross-check (raw-file md5 != fetched md text md5)
    md5_by_media = {}
    for idx, e in enumerate(entries):
        raw = e['response'].get('content', {}).get('text') or ''
        if 'md5_sum' not in raw:
            continue
        try:
            tree = json.loads(raw)
        except Exception:
            continue
        stack = [tree]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if isinstance(node.get('media_id'), str) and node.get('md5_sum'):
                    md5_by_media.setdefault(node['media_id'], node['md5_sum'])
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)

    for r in items:
        r['raw_file_md5_sum'] = md5_by_media.get(r.get('media_id'))
        if r.get('media_title') and r['object_kind'] == 'md_fulltext':
            r['md5_note'] = 'md5_sum 来自 knowledge_list，是原始上传文件 md5；HAR 抓到的 md 正文（13533B）md5=3876051c6da1b786bd0423c817c1b470，与 md5_sum 不同，说明 COS 文本由原始文件转码/重排'

    objects = {}
    for r in items:
        o = objects.setdefault(r['object_id'], {'object_id': r['object_id'], 'object_kind': r['object_kind'],
                                                'media_id': r['media_id'], 'media_title': r['media_title'],
                                                'urls': []})
        o['urls'].append(r['url'])
        if r.get('raw_file_md5_sum'):
            o['raw_file_md5_sum'] = r['raw_file_md5_sum']

    counts = {
        'distinct_url_strings': len(items),
        'unique_objects': len(objects),
        'md_fulltext_urls': sum(1 for r in items if r['object_kind'] == 'md_fulltext'),
        'image_urls': sum(1 for r in items if r['object_kind'] == 'image'),
        'fetched_in_har': sum(1 for r in items if r.get('fetched')),
        'embedded_only': sum(1 for r in items if not r.get('fetched')),
        'valid_now': sum(1 for r in items if r['valid_now']),
        'images_with_bytes_in_har': sum(1 for r in items if r.get('fetched') and r['object_kind'] == 'image'),
    }

    skipped = []
    for idx, e in enumerate(entries):
        t = e['response'].get('content', {}).get('text') or ''
        for m in re.finditer(r'https://(pkb|ima-media-pub-prod|ima-media-pub)[^\s"\\<>]+', t):
            u = m.group(0).replace('\\u0026', '&').replace('\\/', '/')
            skipped.append({'url': u, 'entry': idx, 'reason': 'non-skb host, not in signed_urls scope'})
            break

    return {
        'schema': 1,
        'generated_at': BUILD_TS.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'source_har': os.path.basename(HAR),
        'param_reference': {
            'imaQueryHidden': '1 = 隐藏查询态，阅读器直链',
            'media_id': '文档媒体 ID（md 为 markdown_<kb_hash>_<media_hash>）',
            'media_title': 'URL 编码的文件名（.md）',
            'response-content-type': 'text/markdown; charset=utf-8（服务端强制返回类型）',
            'showToolBar': '0（阅读器 UI 开关）',
            'sign': 'COS 签名，与 t 绑定',
            't': '过期时间：小写十六进制 Unix 秒',
            'imageMogr2/size-limit/15k!': '图片处理参数（COS 图片处理，非签名参数）',
        },
        'counts': counts,
        'objects': sorted(objects.values(), key=lambda o: o['object_id']),
        'items': items,
        'excluded_non_skb': skipped[:12],
    }


def build_auth(har, cookie_map, extver_map, origin_map, ua):
    entries = har['log']['entries']

    def djb2(s):
        h = 5381
        for ch in s:
            h = ((h * 33) + ord(ch)) & 0xFFFFFFFF
        return h & 0x7FFFFFFF

    variants = []
    for cookie, idxs in sorted(cookie_map.items(), key=lambda kv: -len(kv[1])):
        pc = parse_cookie(cookie)
        variants.append({
            'label': 'WEB-VERSION=%s / CLIENT-TYPE=%s' % (pc.get('WEB-VERSION', '?'), pc.get('CLIENT-TYPE', '?')),
            'value': cookie,
            'entries': idxs,
            'parsed': pc,
            'chars': len(cookie),
        })
    primary = variants[0]
    token = primary['parsed'].get('IMA-TOKEN', '')
    bkn_calc = djb2(token)
    bkn_hdr = hm(entries[6]['request']['headers']).get('x-ima-bkn')

    targets = {}
    src = {
        'kb_list': 17, 'kb_home': 16, 'kb_list_folder_F': 45, 'kb_list_folder_shiwu': 27,
        'check_perm': 48, 'content_status': 53, 'history_global': 7, 'history_kb': 26,
        'models_scene1': 8, 'models_scene0': 12, 'activity_type2': 6, 'activity_type1': 15,
        'activities': 21, 'check_device': 22, 'report': 19, 'add_web_history': 55,
    }
    for name, idx in src.items():
        p = entries[idx].get('request', {}).get('postData') or {}
        targets[name] = {
            'entry': idx,
            'method': entries[idx]['request']['method'],
            'path': urlparse(entries[idx]['request']['url']).path.split('/cgi-bin/', 1)[-1],
            'body': p.get('text'),
            'note': {'add_web_history': '实测返回 {"code":51,"msg":"参数错误"}（body 结构不被接受）'}.get(name, ''),
        }

    skb_md_headers = {k: v for k, v in hm(entries[54]['request']['headers']).items() if not k.startswith(':')}
    skb_img_headers = {k: v for k, v in hm(entries[37]['request']['headers']).items() if not k.startswith(':')}

    return {
        'schema': 1,
        'generated_at': BUILD_TS.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'source_har': os.path.basename(HAR),
        'sensitivity': '含实时登录票据（等同账号登录态）。勿入版本库、勿粘贴聊天/工单；脚本只引用本文件，不内联明文。',
        'cookies': {'primary': primary, 'variants': variants},
        'parsed_primary_cookie': primary['parsed'],
        'bkn': {
            'value': bkn_hdr,
            'algorithm': 'djb2(IMA-TOKEN) & 0x7FFFFFFF，与 kit/ima_api.py 一致',
            'verified': bkn_hdr == str(bkn_calc),
            'computed': str(bkn_calc),
        },
        'user_agent': {'value': ua, 'entries': [i for i, e in enumerate(entries)
                                                if hm(e['request']['headers']).get('user-agent') == ua]},
        'origin': {'variants': [{'value': k, 'entries': v} for k, v in origin_map.items()],
                   'primary': {'value': max(origin_map, key=lambda k: len(origin_map[k])),
                               'entries': origin_map[max(origin_map, key=lambda k: len(origin_map[k]))]},
                   'note': '三个扩展 ID：主窗口 ebbbfiig…、Markdown 阅读器 cbgfjbdck…、加密通道 nkohmbng…；entry55 为 https://ima.qq.com'},
        'extension_version': {'value': max(extver_map, key=lambda k: len(extver_map[k]) if k else 0),
                              'variants': {k or '(empty)': v for k, v in extver_map.items()}},
        'from_browser_ima': {'value': '1', 'entries': [i for i, e in enumerate(entries)
                                                       if hm(e['request']['headers']).get('from_browser_ima')]},
        'headers_note': {
            'launch_channelid': {'value': hm(entries[55]['request']['headers']).get('launch_channelid'), 'entries': [55], 'note': '浏览器内 web history 通道'},
            'traceparent': '随机 W3C trace，不参与鉴权，可省略',
            'content_type': 'application/json',
            'accept': 'application/json',
        },
        'replay_targets': targets,
        'skb_request_headers': {'md_fulltext': skb_md_headers, 'image': skb_img_headers},
        'kit_alignment_warnings': [
            'kit/ima_api.py 使用 CLIENT-TYPE=1001、WEB-VERSION=5.21.0、TOKEN-TYPE=0；HAR 实测为 CLIENT-TYPE=256021/256005、WEB-VERSION=5.24.4(5.21.6/5.16.2)、TOKEN-TYPE=14，需按本文件覆盖',
            'entry55 的 cookie 无空格分隔且 CLIENT-TYPE=256005，通用解析应按 ";" strip 后取值',
            'IMA-TOKEN 过期返回 {"code":600001}；token 由原生层 refreshToken 刷新后写回 Extension Cookies',
            'x-ima-bkn 仅随 IMA-TOKEN 变化；本次 token 对应 465368678',
        ],
    }


def split_blob(b64):
    raw = base64.b64decode(b64)
    alts = []
    if len(raw) > 28:
        alts.append({'framing': 'iv12+ct+tag16', 'iv_b64': base64.b64encode(raw[:12]).decode(),
                     'ct_b64': base64.b64encode(raw[12:-16]).decode(),
                     'tag_b64': base64.b64encode(raw[-16:]).decode(),
                     'iv_bytes': 12, 'ct_bytes': len(raw) - 28, 'tag_bytes': 16})
    if len(raw) > 32:
        alts.append({'framing': 'iv16+ct+tag16', 'iv_b64': base64.b64encode(raw[:16]).decode(),
                     'ct_b64': base64.b64encode(raw[16:-16]).decode(),
                     'tag_b64': base64.b64encode(raw[-16:]).decode(),
                     'iv_bytes': 16, 'ct_bytes': len(raw) - 32, 'tag_bytes': 16})
    return raw, alts


def build_encrypted(har):
    e = har['log']['entries'][43]
    req_hm = hm(e['request']['headers'])
    resp_hm = hm(e['response']['headers'])
    req_ct = e['request']['postData']['text']
    resp_ct = e['response']['content']['text']
    req_raw, req_alts = split_blob(req_ct)
    resp_raw, resp_alts = split_blob(resp_ct)
    ckey = req_hm.get('x-ima-ckey')
    ctk = resp_hm.get('x-ima-ctk')
    ctk_exp = int(resp_hm.get('x-ima-ctk-expire'))
    plain48 = har['log']['entries'][48]['request']['postData']['text']

    return {
        'schema': 1,
        'generated_at': BUILD_TS.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'source': {'entry': 43, 'startedDateTime': e['startedDateTime'], 'method': e['request']['method'],
                   'path': urlparse(e['request']['url']).path, 'status': e['response']['status']},
        'request': {
            'headers_subset': {k: req_hm.get(k) for k in (
                'x-ima-cm', 'x-ima-ckey', 'x-ima-bkn', 'extension_version', 'origin',
                'content-type', 'content-length', 'user-agent', 'traceparent', 'from_browser_ima')},
            'cookie_web_version': parse_cookie(req_hm.get('x-ima-cookie', '')).get('WEB-VERSION'),
            'ciphertext_b64': req_ct,
            'ciphertext_chars': len(req_ct),
            'ciphertext_bytes': len(req_raw),
            'framing_candidates': req_alts,
        },
        'ckey': {'header': 'x-ima-ckey', 'value': ckey, 'chars': len(ckey),
                 'bytes': len(base64.b64decode(ckey)),
                 'note': '256B = RSA-2048 加密的 32B AES key（PKCS#1 v1.5 或 OAEP，由 chrome.dll 内实现决定）'},
        'response': {
            'status': e['response']['status'],
            'headers_subset': {k: resp_hm.get(k) for k in (
                'content-type', 'content-length', 'server', 'x-ima-ctk', 'x-ima-ctk-expire',
                'x-upstream-latency', 'access-control-allow-origin')},
            'ciphertext_b64': resp_ct,
            'ciphertext_chars': len(resp_ct),
            'ciphertext_bytes': len(resp_raw),
            'framing_candidates': resp_alts,
        },
        'ctk': {'value': ctk, 'chars': len(ctk), 'bytes': len(base64.b64decode(ctk)),
                'header': 'x-ima-ctk',
                'expire_raw': str(ctk_exp), 'expire_unix': ctk_exp, 'expire_utc': utc(ctk_exp),
                'expire_in_seconds_at_build': int(ctk_exp - BUILD_TS.timestamp()),
                'note': '响应下发，用于后续 x-ima-cm:2（AES Token 模式）；77/78B 原始 token，非 RSA 密文'},
        'plaintext_candidates': [{
            'source': 'entry 48 request body (同 media_id 明文接口)',
            'text': plain48, 'bytes': len(plain48.encode('utf8')),
            'note': '密文 182B 与 149B 明文差 33B：若 GCM 帧为 12+16 则余 5B，可能含附加字段/空白/不同序列化，仅供解密时比对'},
        ],
        'protocol_notes': [
            'x-ima-cm:1 = RSA 握手模式；body = base64(AES-256-GCM blob)，AES key 由 x-ima-ckey 的 RSA 明文包裹',
            '响应体同为 base64 GCM blob，密钥即本次请求随机生成的 AES key；同 ckey+同密文原样重放通常仍可解密响应',
            '下一跳可用响应 x-ima-ctk + x-ima-cm:2（AES Token）省去 RSA',
            'Trpc-Func-Ret: 20004 拒明文 / 20005 加解密失败 / 20006 Token 失效（本次响应无该头，HTTP 200）',
            'ctk-expire 仅约 2 小时（' + utc(ctk_exp) + '），比签名 URL 短，批量任务应优先复用 token 模式',
        ],
        'decryptability': {
            'aes_key_in_har': False,
            'why': 'x-ima-ckey 是「服务端 RSA 公钥」加密的 32B 客户端随机 AES key；HAR 只含公钥密文，没有服务端私钥，无法离线还原 AES key。kit/ima_crypto.py 亦只有公钥。',
            'paths': [
                '进程内调用 chrome.imaFrame.invokeWithCallback({action:"decryptData"})，由原生层用本次会话 key 解密',
                '拿到响应 x-ima-ctk 后改走 x-ima-cm:2 明文 token 模式（token 本身可直接用于后续请求）',
                '重放同一 (x-ima-ckey, body) 对：服务端接受，响应体换新 nonce，需服务端侧或原生桥才能解',
            ],
        },
        'replay_verification': {
            'tested_at': '2026-11-29T14:18:53Z（本机实测，非 HAR 数据）',
            'http_status': 200,
            'response_content_length': 3140,
            'same_length_as_har': True,
            'response_ciphertext_identical': False,
            'response_nonce_rotates': True,
            'original_pair_still_accepted_after_minutes': 34,
            'fresh_ctk_issued': True,
            'conclusion': 'x-ima-cm:1 + 原始 ckey + 原始密文可直接重放（十分钟级窗口内）；响应密文每次重加密，长度稳定 3140B',
        },
        'replay_note': 'replay_curl.sh encrypted_get_media 会原样重放本请求并把响应头/体落到 .last_get_media_*.txt，供 auth-crypto 用同 AES key 解密验证',
    }


def build_replay_script():
    return r'''#!/usr/bin/env bash
# ima.copilot 重放脚本（由 HAR 还原；生成于 _collect/har_out/）
#
# 安全提示：
#   1) 本脚本不含任何票据明文，Cookie/Token 运行时从 auth_replay.json 读取。
#   2) auth_replay.json 等同登录态：勿提交版本库、勿粘贴聊天或工单。
#   3) 交互执行前先关闭历史：set +o history
#      非交互：HISTFILE=/dev/null bash replay_curl.sh kb_list
#   4) 票据过期返回 {"code":600001}，需重新解 Extension Cookies（_collect/kit/extract_session.py）。
set -euo pipefail
set +o history 2>/dev/null || true
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUTH="$HERE/auth_replay.json"
URLS="$HERE/signed_urls.json"
ENC="$HERE/encrypted_sample.json"

_jf() { python - "$1" "$2" <<'PY'
import json, sys
node = json.load(open(sys.argv[1], encoding='utf8'))
for part in sys.argv[2].split('.'):
    while isinstance(node, list):
        node = node[0]
    node = node[int(part)] if part.lstrip('-').isdigit() else node[part]
print(node if isinstance(node, str) else json.dumps(node, ensure_ascii=False))
PY
}
_js() { _jf "$AUTH" "$1"; }

_url() { python - "$URLS" "$1" <<'PY'
import json, sys
from urllib.parse import urlparse
d = json.load(open(sys.argv[1], encoding='utf8'))
kind = sys.argv[2]
c = [i for i in d['items'] if i['object_kind'] == kind]
if not c:
    raise SystemExit('no url for kind ' + kind)
c.sort(key=lambda i: i['t_unix'])
if kind == 'md_fulltext':
    print(c[-1]['url'])
else:
    # 每篇文章取一条最长有效期 URL，按 object 一行
    best = {}
    for i in c:
        oid = urlparse(i['url']).path
        if oid not in best or i['t_unix'] > best[oid]['t_unix']:
            best[oid] = i
    for i in sorted(best.values(), key=lambda x: (x.get('media_title') or '')):
        print('%s\t%s' % (i.get('media_title') or i['object_id'], i['url']))
PY
}

IMA_COOKIE="${IMA_COOKIE:-$(_js cookies.primary.value)}"
IMA_BKN="${IMA_BKN:-$(_js bkn.value)}"
EXT_VER="${EXT_VER:-$(_js extension_version.value)}"
ORIGIN="${ORIGIN:-$(_js origin.primary.value)}"
UA="${UA:-$(_js user_agent.value)}"
BASE="${IMA_BASE:-https://ima.qq.com/cgi-bin}"

ima_post() {  # $1=path  $2=json body
  curl -sS -X POST "$BASE/$1" \
    -H 'content-type: application/json' \
    -H "x-ima-cookie: $IMA_COOKIE" \
    -H 'from_browser_ima: 1' \
    -H "x-ima-bkn: $IMA_BKN" \
    -H "extension_version: $EXT_VER" \
    -H "origin: $ORIGIN" \
    -H "user-agent: $UA" \
    --data-raw "$2"
}

skb_get() {  # $1=url  其余参数透传 curl
  local u="$1"; shift
  curl -sS "$u" -H "user-agent: $UA" -H 'accept: */*' "$@"
}

bkn_of_cookie() {
  python - "$IMA_COOKIE" <<'PY'
import sys
ck = sys.argv[1]
tok = None
for part in ck.split(';'):
    part = part.strip()
    if part.startswith('IMA-TOKEN='):
        tok = part.split('=', 1)[1]
h = 5381
for ch in tok or '':
    h = ((h * 33) + ord(ch)) & 0xFFFFFFFF
print(h & 0x7FFFFFFF)
PY
}

case "${1:-help}" in
  kb_list)          ima_post knowledge_tab_reader/get_knowledge_base_list "$(_js replay_targets.kb_list.body)" ;;
  kb_home)          ima_post knowledge_tab_reader/get_knowledge_base_home_page "$(_js replay_targets.kb_home.body)" ;;
  kb_list_folder)   ima_post knowledge_tab_reader/get_knowledge_list "$(_js replay_targets.kb_list_folder_F.body)" ;;
  kb_list_shiwu)    ima_post knowledge_tab_reader/get_knowledge_list "$(_js replay_targets.kb_list_folder_shiwu.body)" ;;
  check_perm)       ima_post file_manager/check_media_access_perm "$(_js replay_targets.check_perm.body)" ;;
  content_status)   ima_post knowledge_tab_reader/check_content_status_in_knowledge_base "$(_js replay_targets.content_status.body)" ;;
  history_global)   ima_post history/get_history_list "$(_js replay_targets.history_global.body)" ;;
  history_kb)       ima_post history/get_history_list "$(_js replay_targets.history_kb.body)" ;;
  models)           ima_post model_manage/get_models '{"scene":0}' ;;
  activity)         ima_post activity_center/query_activity '{"activity_type":2}' ;;
  encrypted_get_media)
      curl -sS -D "$HERE/.last_get_media_headers.txt" -X POST "$BASE/s/file_manager/get_media" \
        -H 'content-type: application/json' \
        -H "x-ima-cookie: $IMA_COOKIE" \
        -H 'from_browser_ima: 1' \
        -H "x-ima-bkn: $IMA_BKN" \
        -H "extension_version: $EXT_VER" \
        -H "origin: $ORIGIN" \
        -H "user-agent: $UA" \
        -H "x-ima-cm: $(_jf "$ENC" request.headers_subset.x-ima-cm)" \
        -H "x-ima-ckey: $(_jf "$ENC" ckey.value)" \
        --data-raw "$(_jf "$ENC" request.ciphertext_b64)" \
        -o "$HERE/.last_get_media_body.txt"
      echo "headers -> $HERE/.last_get_media_headers.txt"
      echo "body    -> $HERE/.last_get_media_body.txt";;
  md_get)           skb_get "$(_url md_fulltext)" ;;
  md_head)          skb_get "$(_url md_fulltext)" -I ;;
  md_range)         skb_get "$(_url md_fulltext)" -r 0-1023 ;;
  image)            while IFS=$'\t' read -r name u; do
                      [ -n "$name" ] || continue
                      code=$(skb_get "$u" -o /dev/null -w '%{http_code} %{size_download}')
                      echo "${code}  ${name}"
                    done < <(_url image | tr -d '\r') ;;
  bkn)              echo "header=$IMA_BKN computed=$(bkn_of_cookie)" ;;
  url_md)           _url md_fulltext ;;
  url_image)        _url image ;;
  help|*)
    sed -n '2,8p' "$0"
    echo
    echo "commands: kb_list kb_home kb_list_folder kb_list_shiwu check_perm content_status"
    echo "          history_global history_kb models activity encrypted_get_media"
    echo "          md_get md_head md_range image url_md url_image bkn" ;;
esac
'''


def main():
    har = load_har()
    inv, cookie_map, extver_map, origin_map, ua = build_inventory(har)
    signed = build_signed(har)
    auth = build_auth(har, cookie_map, extver_map, origin_map, ua)
    enc = build_encrypted(har)

    def dump(name, obj):
        path = os.path.join(HERE, name)
        with open(path, 'w', encoding='utf8', newline='\n') as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
            f.write('\n')
        return os.path.getsize(path)

    sizes = {
        'inventory.json': dump('inventory.json', inv),
        'signed_urls.json': dump('signed_urls.json', signed),
        'auth_replay.json': dump('auth_replay.json', auth),
        'encrypted_sample.json': dump('encrypted_sample.json', enc),
    }
    script = build_replay_script()
    with open(os.path.join(HERE, 'replay_curl.sh'), 'w', encoding='utf8', newline='\n') as f:
        f.write(script)
    sizes['replay_curl.sh'] = os.path.getsize(os.path.join(HERE, 'replay_curl.sh'))

    print(json.dumps({
        'sizes': sizes,
        'entries': len(inv['entries']),
        'groups': inv['summary']['by_group'],
        'signed_counts': signed['counts'],
        'cookies': [v['label'] for v in auth['cookies']['variants']],
        'bkn_verified': auth['bkn']['verified'],
        'encrypted_bytes': {'req': enc['request']['ciphertext_bytes'], 'resp': enc['response']['ciphertext_bytes'],
                            'ckey': enc['ckey']['bytes'], 'ctk': enc['ctk']['bytes']},
        'ctk_expire_utc': enc['ctk']['expire_utc'],
    }, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
