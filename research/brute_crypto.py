import os
import base64, json, itertools, urllib.request, urllib.error
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from ima_collect import api as A
from ima_collect import crypto

KB = os.environ.get('IMA_KB_ID', '')
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')

pub = RSA.import_key(crypto.PUBKEY_PEM)
s = A.load_session()
tok = s['IMA-TOKEN']
body_obj = {'mediaId': MID, 'knowledgeBaseId': KB, 'scene': 4}
plaintext = json.dumps(body_obj, ensure_ascii=False).encode('utf8')


def build(keylen, ivlen, layout, padding, hdr_enc, ctype):
    key = get_random_bytes(keylen)
    iv = get_random_bytes(ivlen)
    c = AES.new(key, AES.MODE_GCM, nonce=iv)
    ct, tag = c.encrypt_and_digest(plaintext)

    if layout == 'iv+ct+tag':
        blob = iv + ct + tag
    elif layout == 'iv+tag+ct':
        blob = iv + tag + ct
    elif layout == 'tag+iv+ct':
        blob = tag + iv + ct
    elif layout == 'iv+ct|tag':
        blob = iv + ct
        extra_tag = tag
    else:
        raise ValueError(layout)

    payload = base64.b64encode(blob).decode('ascii')
    if layout == 'iv+ct|tag':
        payload = payload + tag.hex()

    if padding == 'pkcs1':
        ckey = base64.b64encode(PKCS1_v1_5.new(pub).encrypt(key)).decode('ascii')
    else:
        from Crypto.Cipher import PKCS1_OAEP
        from Crypto.Hash import SHA1
        ckey = base64.b64encode(PKCS1_OAEP.new(pub, hashAlgo=SHA1).encrypt(key)).decode('ascii')

    if hdr_enc == 'hex':
        ckey = ckey  # keep base64; hex mode applies to rsa bytes
        ckey = PKCS1_v1_5.new(pub).encrypt(key).hex()

    return {'x-ima-cm': '1', 'x-ima-ckey': ckey}, payload


def send(headers, payload, ctype):
    req = urllib.request.Request('https://ima.qq.com/cgi-bin/s/file_manager/get_media',
                                data=payload.encode(), method='POST')
    req.add_header('Content-Type', ctype)
    req.add_header('x-ima-cookie', A.cookie_string(s, tok))
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(A.bkn(tok)))
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.headers.get('Trpc-Func-Ret'), r.read()[:120]
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Trpc-Func-Ret'), e.read()[:120]
    except Exception as e:
        return -1, None, str(e).encode()


results = {}
for keylen, ivlen, layout, padding, hdr_enc, ctype in itertools.product(
        [32, 16], [12, 16], ['iv+ct+tag'], ['pkcs1', 'oaep'], ['b64', 'hex'],
        ['application/json', 'text/plain']):
    try:
        h, p = build(keylen, ivlen, layout, padding, hdr_enc, ctype)
    except Exception as e:
        continue
    st, ret, body = send(h, p, ctype)
    key = f'key{keylen} iv{ivlen} {padding} {hdr_enc} {ctype}'
    results[key] = (st, ret)
    print(f'{key:60s} -> {st} ret={ret}')

print()
print('--- 非 20005 的组合 ---')
for k, v in results.items():
    if v[1] != '20005':
        print(k, v)
