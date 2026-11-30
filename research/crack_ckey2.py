"""穷举 RSA 包裹方案 × 候选公钥 × AES key 长度，寻找能通过 20005 的组合。

关键判据：用 HAR 原对重放 = 200，随机 ckey = 20005，说明 20005 即「ckey 解不开」。
"""
import os
import base64
import itertools
import json
import urllib.error
import urllib.request

from Crypto.Cipher import AES, PKCS1_v1_5, PKCS1_OAEP
from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from ima_collect import crypto as C

from ima_collect.paths import AUTH_REPLAY, DECRYPTED_MEDIA as _DM
AUTH = json.load(open(AUTH_REPLAY, encoding='utf8'))
COOKIE = AUTH['cookies']['primary']['value']
BKN = 465368678
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')
KB = os.environ.get('IMA_KB_ID', '')
PLAIN = json.dumps({'knowledgeBaseId': KB, 'mediaId': MID, 'scene': 4},
                   ensure_ascii=False).encode('utf8')
print('plain len', len(PLAIN))


def post(body_b64, ckey_b64, ctype='application/json'):
    req = urllib.request.Request('https://ima.qq.com/cgi-bin/s/file_manager/get_media',
                                 data=body_b64.encode(), method='POST')
    req.add_header('content-type', ctype)
    req.add_header('x-ima-cookie', COOKIE)
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(BKN))
    req.add_header('extension_version', '5.24.4')
    req.add_header('origin', 'chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi')
    req.add_header('x-ima-cm', '1')
    req.add_header('x-ima-ckey', ckey_b64)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.headers.get('Trpc-Func-Ret'), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Trpc-Func-Ret'), e.read()
    except Exception as e:
        return -1, str(e), b''


def enc(pub, key, mode):
    if mode == 'pkcs1':
        return PKCS1_v1_5.new(pub).encrypt(key)
    if mode == 'oaep1':
        return PKCS1_OAEP.new(pub, hashAlgo=SHA1).encrypt(key)
    if mode == 'oaep256':
        return PKCS1_OAEP.new(pub, hashAlgo=SHA256).encrypt(key)
    if mode == 'raw':
        return key.rjust(pub.size_in_bytes(), b'\x00')
    raise ValueError(mode)


def main():
    keys = {'ima_crypto': C.PUBKEY_PEM}
    for f in (os.path.join(os.path.dirname(AUTH_REPLAY), 'rsa_pub_b64.txt'),
              os.path.join(os.path.dirname(AUTH_REPLAY), 'secure_pref_key.txt')):
        b = open(f, 'rb').read().strip()
        if b.startswith(b'-----'):
            continue
        keys[f] = b'-----BEGIN PUBLIC KEY-----\n' + b + b'\n-----END PUBLIC KEY-----\n'

    for name, pem in keys.items():
        pub = RSA.import_key(pem)
        for keylen, mode, ctype in itertools.product((32, 16),
                                                     ('pkcs1', 'oaep1', 'oaep256'),
                                                     ('application/json',)):
            key = get_random_bytes(keylen)
            iv = get_random_bytes(12)
            c = AES.new(key, AES.MODE_GCM, nonce=iv)
            ct, tag = c.encrypt_and_digest(PLAIN)
            blob = iv + ct + tag
            body = base64.b64encode(blob).decode()
            ckey = base64.b64encode(enc(pub, key, mode)).decode()
            st, ret, resp = post(body, ckey, ctype)
            mark = '★★★' if st == 200 else ''
            print(f'{name:24s} k{keylen} {mode:7s} -> {st} ret={ret} len={len(resp)} {mark}')
            if st == 200 and resp:
                rb = base64.b64decode(resp)
                for il in (12, 16):
                    try:
                        pt = AES.new(key, AES.MODE_GCM, nonce=rb[:il]).decrypt_and_verify(
                            rb[il:-16], rb[-16:])
                        print('  DECRYPTED iv', il, pt[:200])
                        open(_DM, 'w', encoding='utf8').write(
                            json.dumps({'framing': f'iv{il}', 'pt': pt.decode('utf8', 'ignore')},
                                       ensure_ascii=False, indent=1))
                    except Exception:
                        pass


if __name__ == '__main__':
    main()
