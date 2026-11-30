"""用 IMA-REFRESH-TOKEN 换新小票（VALID 7200s），写回 session.json。

协议：POST /cgi-bin/auth_login/refresh
  body: {"user_id": "<IMA-UID>", "refresh_token": "<IMA-REFRESH-TOKEN>"}
  回包: {"code":0,"token":"<新 IMA-TOKEN>","token_valid_time":"7200","user_id":"..."}
  无 refresh_token 轮换（回包不含新 refresh_token，旧票继续可用）
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

from . import api as A

from .paths import SESSION_FILE as SESSION


def refresh(session=None, write=True):
    s = session or A.load_session()
    tok, ref, uid = s['IMA-TOKEN'], s['IMA-REFRESH-TOKEN'], s['IMA-UID']
    ck = '; '.join([
        'PLATFORM=H5', 'CLIENT-TYPE=256021', 'WEB-VERSION=5.24.4',
        f'IMA-GUID={s.get("IMA-GUID", "")}', f'IMA-UID={uid}',
        f'IMA-TOKEN={tok}', f'IMA-REFRESH-TOKEN={ref}', 'UID-TYPE=2', 'TOKEN-TYPE=14'])
    body = json.dumps({'user_id': uid, 'refresh_token': ref}, ensure_ascii=False).encode()
    req = urllib.request.Request(f'{A.HOST}/cgi-bin/auth_login/refresh', data=body, method='POST')
    req.add_header('content-type', 'application/json')
    req.add_header('x-ima-cookie', ck)
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(A.bkn(tok)))
    req.add_header('extension_version', '5.24.4')
    req.add_header('origin', 'chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi')
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            d = json.loads(r.read().decode('utf8'))
    except urllib.error.HTTPError as e:
        try:
            d = json.loads(e.read().decode('utf8'))
        except Exception:
            return {'ok': False, 'error': f'HTTP {e.code}'}
    if d.get('code') != 0 or not d.get('token'):
        return {'ok': False, 'code': d.get('code'), 'msg': d.get('msg')}

    s2 = dict(s)
    s2['IMA-TOKEN'] = d['token']
    if d.get('refresh_token'):
        s2['IMA-REFRESH-TOKEN'] = d['refresh_token']
    s2['IMA-TOKEN-REFRESHED-AT'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    s2['IMA-TOKEN-VALID-SECONDS'] = str(d.get('token_valid_time') or '')
    if write:
        json.dump(s2, open(SESSION, 'w', encoding='utf8'), ensure_ascii=False, indent=1)
    return {'ok': True, 'token': d['token'], 'valid_s': d.get('token_valid_time'),
            'session': s2}


if __name__ == '__main__':
    res = refresh()
    if res['ok']:
        print(f'refresh ok, token_valid={res["valid_s"]}s, len={len(res["token"])}')
        st, d = A.post('knowledge_tab_reader/get_knowledge_list',
                       {'sort_type': 9, 'need_default_cover': True,
                        'knowledge_base_id': os.environ.get('IMA_KB_ID', ''),
                        'cursor': '', 'limit': 50, 'version': '', 'ext_info': {}})
        print('verify get_knowledge_list -> code', d.get('code'),
              'items', len(d.get('knowledge_list') or []))
    else:
        print('refresh failed:', res)
