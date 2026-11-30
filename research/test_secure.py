import os
import json, urllib.request, urllib.error
from ima_collect import api as A
from ima_collect import crypto

KB = os.environ.get('IMA_KB_ID', '')
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')

cipher = crypto.ImaCipher()


def secure_post(path, body):
    s = A.load_session()
    tok = s['IMA-TOKEN']
    text = json.dumps(body, ensure_ascii=False)
    hdrs, enc = cipher.encrypt_request(text)
    req = urllib.request.Request(f'https://ima.qq.com/cgi-bin/{path}', data=enc.encode(), method='POST')
    req.add_header('Content-Type', 'text/plain')
    req.add_header('x-ima-cookie', A.cookie_string(s, tok))
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(A.bkn(tok)))
    for k, v in hdrs.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode('utf8', 'ignore')
            ret = r.headers.get('Trpc-Func-Ret')
            ctk = r.headers.get('x-ima-ctk')
            exp = r.headers.get('x-ima-ctk-expire')
            if ctk and exp:
                cipher.set_token(ctk, exp)
            print('  status', r.status, 'Trpc-Func-Ret', ret, 'ctk?', bool(ctk))
            plain = cipher.decrypt_response(raw)
            return json.loads(plain)
    except urllib.error.HTTPError as e:
        print('  HTTPError', e.code, e.headers.get('Trpc-Func-Ret'), e.read()[:200])
        return None
    except Exception as e:
        print('  ERR', type(e).__name__, e)
        return None


print('--- RSA 模式 ---')
r = secure_post('s/file_manager/get_media', {'mediaId': MID, 'knowledgeBaseId': KB, 'scene': 4})
if r:
    print(json.dumps(r, ensure_ascii=False, indent=1)[:1200])

print('\n--- AES Token 模式（复用 token）---')
if cipher.has_token():
    r2 = secure_post('s/file_manager/get_media', {'mediaId': MID, 'knowledgeBaseId': KB, 'scene': 4})
    if r2:
        print(json.dumps(r2, ensure_ascii=False, indent=1)[:800])
else:
    print('  未获得 token')
