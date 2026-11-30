"""判定 x-ima-ckey 到底用哪把 RSA 公钥包裹，以及 AES/GCM 的帧布局。

做法：每个候选公钥 + 每组 (keylen, ivlen, padding, content-type) 发一个 cm:1 请求，
按 Trpc-Func-Ret 采样：
  20005 = 服务端解不出 ckey（公钥/填充不对）
  200    = 通关，同时尝试用本地 AES key 解响应，验证帧布局
"""
import os
import base64
import itertools
import json
import urllib.error
import urllib.request

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from ima_collect import crypto as C

from ima_collect.paths import AUTH_REPLAY as _AUTH_PATH
HERE_AUTH = _AUTH_PATH
A = json.load(open(HERE_AUTH, encoding='utf8'))
COOKIE = A['cookies']['primary']['value']
BKN = 465368678
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')
KB = os.environ.get('IMA_KB_ID', '')
PLAIN = json.dumps({'mediaId': MID, 'knowledgeBaseId': KB, 'scene': 4},
                   ensure_ascii=False).encode()


def pem_variants():
    out = {'ima_crypto': C.PUBKEY_PEM}
    for f in (os.path.join(os.path.dirname(_AUTH_PATH), 'rsa_pub_b64.txt'),
              os.path.join(os.path.dirname(_AUTH_PATH), 'secure_pref_key.txt')):
        b = open(f, 'rb').read().strip()
        out[f] = b'-----BEGIN PUBLIC KEY-----\n' + b + b'\n-----END PUBLIC KEY-----\n'
    return out


def post(body_b64: str, ckey_b64: str, ctype: str):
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
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, r.headers.get('Trpc-Func-Ret'), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Trpc-Func-Ret'), e.read()


def rsa_enc(pub, key: bytes, pad: str):
    if pad == 'pkcs1':
        return PKCS1_v1_5.new(pub).encrypt(key)
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.Hash import SHA1
    return PKCS1_OAEP.new(pub, hashAlgo=SHA1).encrypt(key)


def try_frame(key: bytes, blob: bytes):
    for ivlen in (12, 16, 8):
        for tagpos in ('tail', 'front'):
            if tagpos == 'tail':
                iv, ct, tag = blob[:ivlen], blob[ivlen:-16], blob[-16:]
            else:
                iv, ct, tag = blob[:ivlen], blob[16 + ivlen:], blob[ivlen:16 + ivlen]
            try:
                pt = AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag)
                return f'iv{ivlen}/{tagpos}', pt
            except Exception:
                pass
        # 无 tag（CTR）
        try:
            iv, ct = blob[:ivlen], blob[ivlen:]
            pt = AES.new(key, AES.MODE_CTR, nonce=b'',
                         initial_value=int.from_bytes(iv, 'big')).decrypt(ct)
            if pt[:1] in (b'{', b'['):
                return f'ctr-iv{ivlen}', pt
        except Exception:
            pass
    return None, None


def main():
    hits = []
    for name, pem in pem_variants().items():
        pub = RSA.import_key(pem)
        for keylen, ivlen, pad, ctype in itertools.product(
                (32,), (12, 16), ('pkcs1', 'oaep'), ('application/json', 'text/plain')):
            key = get_random_bytes(keylen)
            iv = get_random_bytes(ivlen)
            c = AES.new(key, AES.MODE_GCM, nonce=iv)
            ct, tag = c.encrypt_and_digest(PLAIN)
            blob = iv + ct + tag
            body = base64.b64encode(blob).decode()
            ckey = base64.b64encode(rsa_enc(pub, key, pad)).decode()
            st, ret, resp = post(body, ckey, ctype)
            tag_s = 'OK' if st == 200 else f'HTTP{st}'
            print(f'{name:30s} key{keylen} iv{ivlen} {pad:5s} {ctype:18s} -> {tag_s} ret={ret} len={len(resp)}')
            if st == 200 and resp[:1] in (b'E', b'i', b'n'):
                try:
                    rblob = base64.b64decode(resp)
                except Exception:
                    continue
                fr, pt = try_frame(key, rblob)
                print('    frame:', fr, 'ptlen', len(pt) if pt else 0)
                if pt:
                    print('    PT:', pt[:400])
                    hits.append((name, pad, ivlen, fr, pt, key))
    print('\n=== hits ===')
    for h in hits:
        print(h[:4])


if __name__ == '__main__':
    main()
