"""
Step 2 —— ima 知识库 HTTP 客户端。

协议要点（从扩展 Service Worker 源码还原）：
  Base   : https://ima.qq.com/cgi-bin/
  Header : x-ima-cookie（键值对用 "; " 拼接）
           from_browser_ima: 1
           x-ima-bkn: djb2(IMA-TOKEN) & 0x7FFFFFFF
  Body   : JSON，字段名后端要 snake_case（camelCase 会被 snakify）
  Auth   : IMA-TOKEN 过期返回 {"code":600001}；需重跑 extract_session.py
"""
import json, os, urllib.request, urllib.error, time

from .paths import SESSION_FILE as SESSION
HOST = 'https://ima.qq.com'
VERSION = os.environ.get('IMA_WEB_VERSION', '5.24.4')


def load_session():
    return json.load(open(SESSION, encoding='utf8'))


def bkn(token: str) -> int:
    h = 5381
    for ch in token:
        h = ((h * 33) + ord(ch)) & 0xFFFFFFFF
    return h & 0x7FFFFFFF


def cookie_string(s, token=None):
    token = token or s['IMA-TOKEN']
    parts = [
        'PLATFORM=H5',
        'CLIENT-TYPE=1001',
        f'WEB-VERSION={VERSION}',
        f'IMA-GUID={s.get("IMA-GUID", "")}',
        f'IMA-UID={s["IMA-UID"]}',
        f'IMA-TOKEN={token}',
        f'IMA-REFRESH-TOKEN={s.get("IMA-REFRESH-TOKEN", "")}',
        f'UID-TYPE={s.get("UID-TYPE", "2")}',
        'TOKEN-TYPE=0',
    ]
    return '; '.join(parts)


def post(path, body, retries=2):
    s = load_session()
    tok = s['IMA-TOKEN']
    payload = json.dumps(body, ensure_ascii=False).encode('utf8')
    for attempt in range(retries + 1):
        req = urllib.request.Request(f'{HOST}/cgi-bin/{path}', data=payload, method='POST')
        req.add_header('Content-Type', 'application/json')
        req.add_header('x-ima-cookie', cookie_string(s, tok))
        req.add_header('from_browser_ima', '1')
        req.add_header('x-ima-bkn', str(bkn(tok)))
        req.add_header('extension_version', VERSION)
        req.add_header('User-Agent',
                       'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                       '(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36')
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.loads(r.read().decode('utf8'))
                if data.get('code') == 600001:
                    raise RuntimeError('票据过期：请重跑 extract_session.py')
                return r.status, data
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                time.sleep(3 * (attempt + 1)); continue
            try:
                return e.code, json.loads(e.read().decode('utf8'))
            except Exception:
                return e.code, {}
        except RuntimeError:
            raise
        except Exception as e:
            if attempt < retries:
                time.sleep(2 * (attempt + 1)); continue
            return -1, {'error': str(e)}
