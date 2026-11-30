"""s/file_manager/get_media 端到端解密 -> 签名 URL。

用法:
  python decrypt_get_media.py                    # 用 session.json，重新握手拉指定 media
  python decrypt_get_media.py --offline-har      # 只展示 HAR 静态样本的离线结论

产出:
  ../har_out/decrypted_media.json   明文 + jump_url_info.url + 元信息
"""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from ima_collect import api as A
from ima_collect import crypto as C

from ima_collect.paths import DECRYPTED_MEDIA as OUT, ENCRYPTED_SAMPLE as _ENC
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')
KB = os.environ.get('IMA_KB_ID', '')


def secure_get_media(body: dict, session=None):
    """返回 (status, headers, raw_body, cipher, auth_notes)。"""
    s = session or A.load_session()
    tok = s['IMA-TOKEN']
    cipher = C.ImaCipher()
    headers, body_b64 = cipher.encrypt_request(json.dumps(body, ensure_ascii=False))

    req = urllib.request.Request('https://ima.qq.com/cgi-bin/s/file_manager/get_media',
                                 data=body_b64.encode(), method='POST')
    req.add_header('content-type', 'application/json')
    req.add_header('x-ima-cookie', A.cookie_string(s, tok))
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(A.bkn(tok)))
    req.add_header('extension_version', A.VERSION)
    req.add_header('origin', 'chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi')
    req.add_header('user-agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                                 'AppleWebKit/537.36 (KHTML, like Gecko) '
                                 'Chrome/150.0.0.0 Safari/537.36 IMA/150.0.7871.5584')
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(), cipher, headers
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(), cipher, headers


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--offline-har', action='store_true', help='仅报告 HAR 样本结论')
    ap.add_argument('--media-id', default=MID)
    ap.add_argument('--kb', default=KB)
    ap.add_argument('--scene', type=int, default=4)
    args = ap.parse_args()

    if args.offline_har:
        d = json.load(open(_ENC,
                          encoding='utf8'))
        print('HAR 样本（entry 43）结论：')
        print('  x-ima-cm=1, x-ima-ckey 为 RSA-2048/OAEP-SHA256 包裹的 16B AES key')
        print('  服务端每次重加密响应，同 (ckey, body) 重放仍可解（十分钟级窗口）')
        print('  离线无 key：HAR 只有密文与 ckey；ckey 是公钥加密，无私钥不可逆')
        print('  实测解出路径：自生成 16B key -> RSA-OAEP 包裹 -> 解密响应')
        return

    body = {'knowledgeBaseId': args.kb, 'mediaId': args.media_id, 'scene': args.scene}
    st, h, raw, cipher, req_hdrs = secure_get_media(body)
    ret = h.get('trpc-func-ret')
    print(f'HTTP {st} Trpc-Func-Ret={ret} len={len(raw)} '
          f'ctk={"x-ima-ctk" in h} cm={req_hdrs.get("x-ima-cm")}')
    if st != 200:
        print('失败；raw head:', raw[:120])
        raise SystemExit(1)

    plain = cipher.decrypt_response(raw.decode('ascii'))
    obj = json.loads(plain)
    jump = obj.get('jump_url_info') or {}
    url = jump.get('url') or obj.get('jump_url') or ''

    out = {
        'schema': 1,
        'generated_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'source': {'path': '/cgi-bin/s/file_manager/get_media', 'mode': 'cm:1->cm:2',
                  'trpc_func_ret': ret},
        'request_plaintext': body,
        'request_headers_used': req_hdrs,
        'response_plaintext': plain,
        'jump_url_info': jump,
        'jump_url': url,
        'jump_url_meta': {
            't_raw': _param(url, 't'),
            't_unix': _hex_to_unix(_param(url, 't')),
            'sign': _param(url, 'sign'),
            'expires_utc': _utc(_hex_to_unix(_param(url, 't'))),
            'source_label': '加密解密',
        },
        'media': {
            'media_id': args.media_id,
            'knowledge_base_id': args.kb,
            'title': obj.get('title'),
            'file_size': obj.get('file_size'),
            'word_count': obj.get('word_count'),
            'content_type': obj.get('content_type'),
            'action': obj.get('action'),
            'access_status': jump.get('access_status'),
            'source_path': obj.get('source_path'),
        },
        'protocol': {
            'rsa': 'RSA-2048 / OAEP(SHA-256)',
            'aes': 'AES-128-GCM',
            'framing': 'base64(iv12 + ct + tag16)',
            'key_reuse': 'cm:2 沿用同一 AES key，服务端按 ctk 引用',
        },
    }
    json.dump(out, open(OUT, 'w', encoding='utf8'), ensure_ascii=False, indent=1)
    print('jump_url:', url[:200])
    print('t=', out['jump_url_meta']['t_unix'], out['jump_url_meta']['expires_utc'])
    print('->', os.path.abspath(OUT))


def _param(url, name):
    from urllib.parse import urlparse, parse_qs
    q = parse_qs(urlparse(url).query)
    return (q.get(name) or [''])[0]


def _hex_to_unix(t):
    try:
        return int(t, 16)
    except Exception:
        return 0


def _utc(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts)) if ts else ''


if __name__ == '__main__':
    main()
