"""cm:1 -> cm:2 密钥复用语义验证（修正版：AES-128 + RSA-OAEP-SHA256 + iv12）。"""
import os
import json
import urllib.error
import urllib.request

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

from ima_collect import crypto as C

from ima_collect.paths import AUTH_REPLAY
AUTH = json.load(open(AUTH_REPLAY, encoding='utf8'))
COOKIE = AUTH['cookies']['primary']['value']
BKN = 465368678
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')
KB = os.environ.get('IMA_KB_ID', '')
PLAIN = json.dumps({'knowledgeBaseId': KB, 'mediaId': MID, 'scene': 4},
                   ensure_ascii=False).encode('utf8')
PUB = RSA.import_key(C.PUBKEY_PEM)


def post(headers, blob: bytes):
    req = urllib.request.Request('https://ima.qq.com/cgi-bin/s/file_manager/get_media',
                                 data=base64.b64encode(blob), method='POST')
    req.add_header('content-type', 'application/json')
    req.add_header('x-ima-cookie', COOKIE)
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(BKN))
    req.add_header('extension_version', '5.24.4')
    req.add_header('origin', 'chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi')
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def enc_gcm(key, plain):
    iv = get_random_bytes(12)
    c = AES.new(key, AES.MODE_GCM, nonce=iv)
    ct, tag = c.encrypt_and_digest(plain)
    return iv + ct + tag


def dec_all(key, resp):
    out = []
    if not resp:
        return out
    try:
        blob = base64.b64decode(resp)
    except Exception:
        return out
    for il in (12, 16):
        for tagpos in ('tail', 'front'):
            try:
                if tagpos == 'tail':
                    iv, ct, tag = blob[:il], blob[il:-16], blob[-16:]
                else:
                    iv, tag, ct = blob[:il], blob[il:il + 16], blob[il + 16:]
                out.append((f'gcm-iv{il}-{tagpos}',
                            AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag)))
            except Exception:
                pass
    # CTR 无常量 tag
    try:
        iv, ct = blob[:16], blob[16:]
        pt = AES.new(key, AES.MODE_CTR, nonce=b'', initial_value=int.from_bytes(iv, 'big')).decrypt(ct)
        if pt[:1] in (b'{', b'['):
            out.append(('ctr-iv16', pt))
    except Exception:
        pass
    return out


def main():
    key = get_random_bytes(16)
    blob = enc_gcm(key, PLAIN)
    ckey = base64.b64encode(PKCS1_OAEP.new(PUB, hashAlgo=SHA256).encrypt(key)).decode()
    st, h, resp = post({'x-ima-cm': '1', 'x-ima-ckey': ckey}, blob)
    print(f'[cm:1] {st} ret={h.get("trpc-func-ret")} ctk={"x-ima-ctk" in h} '
          f'exp={h.get("x-ima-ctk-expire")} len={len(resp)}')
    for fr, pt in dec_all(key, resp):
        print(f'  resp1 [{fr}] {len(pt)}B -> {pt[:120]}')
    ctk = h.get('x-ima-ctk')
    if not ctk or st != 200:
        print('  无 ctk，终止')
        return

    print('[cm:2] 同 key 发新请求')
    blob2 = enc_gcm(key, PLAIN)
    st2, h2, resp2 = post({'x-ima-cm': '2', 'x-ima-ctk': ctk}, blob2)
    print(f'  {st2} ret={h2.get("trpc-func-ret")} newctk={"x-ima-ctk" in h2} len={len(resp2)}')
    if st2 == 200:
        for fr, pt in dec_all(key, resp2):
            print(f'   resp2 [{fr}] {len(pt)}B -> {pt[:120]}')
    else:
        print('  20005 -> cm:2 不复用请求侧 key；token 与 key 绑定方式待定')

        # 试探：token 可能就是被服务端保存的 AES key（16B raw = 22 b64 chars，但 ctk 77B）
        raw_ctk = base64.b64decode(ctk)
        print('  ctk raw len', len(raw_ctk), 'head', raw_ctk[:16].hex())
        # 若 ctk 是 wrapped key：试 OAEP 解包（需要私钥，不可能）；试前16B/后16B作为新key
        for name, k in (('ctk[0:16]', raw_ctk[:16]), ('ctk[16:32]', raw_ctk[16:32]),
                        ('ctk[-16:]', raw_ctk[-16:]), ('sha256(ctk)[:16]', None)):
            if k is None:
                import hashlib
                k = hashlib.sha256(raw_ctk).digest()[:16]
            blob3 = enc_gcm(k, PLAIN)
            st3, h3, resp3 = post({'x-ima-cm': '2', 'x-ima-ctk': ctk}, blob3)
            print(f'   key={name} -> {st3} ret={h3.get("trpc-func-ret")} len={len(resp3)}')


if __name__ == '__main__':
    main()
