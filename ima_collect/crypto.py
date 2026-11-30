r"""ima.copilot 加密通道 (/cgi-bin/s/*) 客户端实现（实战验证版）。

协议（逆向自 chrome.dll 内 tencent\chrome\browser\crypto\ima_data_cipher.cc 的字符串表
+ 实测握手）：

  RSA 模式（首次握手, x-ima-cm: 1）:
    AES-128-GCM 加密 body（nonce 12B + ciphertext + tag 16B 尾置）
    RSA-2048 公钥 / OAEP(SHA-256) 包裹 16B AES key -> base64 放入 x-ima-ckey
    body: base64(iv + ct + tag)，Content-Type: application/json

  AES Token 模式（x-ima-cm: 2）:
    x-ima-ctk: 服务端下发的 token（77B base64）
    body: 用**同一把 AES key** 加密（服务端 token 只是对该 key 的引用/租约）
    实测：cm:2 发请求成功且响应仍用同一 key 可解 -> 不必重新 RSA

  响应: 同样 base64(iv12 + ct + tag16)，用请求侧 AES key 解。
  错误: HTTP 403 + Trpc-Func-Ret:
    20004 = 拒收明文（未带 x-ima-cm / 带了但格式错）
    20005 = 加解密失败（ckey 解不开 / GCM tag 不对）
    20006 = Token 失效（ctk 过期或非法）

健壮性:
    decrypt_response 支持 iv=12/16 两候选 + tag 尾置/前置；
    encrypt_request 默认 AES-128 + OAEP-SHA256 + iv12（实测唯一可通过服务端的组合）。
"""
import base64
import json
import os

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

PUBKEY_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9h6SY1LO88wRVKdOC5U
tjYTXfMpUqCK22FemW9ba4812nVjF4Va+guoHXdBePkhsQmz94PeqqZiSN/YekiV
CU6HbWivdhKcs6LcYMT+sw4cwtMZ1NOJEkY1ujOWFnmNmpK243wwlf+RwE/L+xOJ
8vy/EBuYDv06M+BbccO832bOpWsOFYPPP5KtOmOaqXq6Fgu1vOrXmQIo0q8WmO09
PvjHLwIruqthV2dBcVI1qMEKejM1SKwzCWb78t+fUsr3OjDqApWma3h10hGKcin4
NIGdfITwmiBmS+R1Mr8P/ssNq0ptvr9+VqUvsJD7ASVCPo9EG658fZYGil6oH5JN
OQIDAQAB
-----END PUBLIC KEY-----"""

_MODE_RSA = '1'
_MODE_AES = '2'

ERR_REJECT_PLAIN = '20004'
ERR_CRYPTO_FAIL = '20005'
ERR_TOKEN_EXPIRE = '20006'


class ImaCipher:
    def __init__(self, key_size: int = 16):
        self.pub = RSA.import_key(PUBKEY_PEM)
        self.aes_key = None          # 16B (AES-128) 实测；接口留 key_size 兼容
        self.token = None
        self.token_expire = 0
        self.key_size = key_size

    # ---------- 底层 ----------

    @staticmethod
    def _gcm_encrypt(key: bytes, plaintext: bytes, ivlen: int = 12):
        iv = get_random_bytes(ivlen)
        c = AES.new(key, AES.MODE_GCM, nonce=iv)
        ct, tag = c.encrypt_and_digest(plaintext)
        return iv + ct + tag

    @staticmethod
    def _gcm_decrypt_candidates(key: bytes, blob: bytes):
        """返回 (framing, plaintext)；失败返回 (None, None)。"""
        for ivlen in (12, 16):
            for tagpos in ('tail', 'front'):
                try:
                    if tagpos == 'tail':
                        iv, ct, tag = blob[:ivlen], blob[ivlen:-16], blob[-16:]
                    else:
                        iv, tag, ct = blob[:ivlen], blob[ivlen:ivlen + 16], blob[ivlen + 16:]
                    pt = AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag)
                    return f'gcm-iv{ivlen}-{tagpos}', pt
                except Exception:
                    continue
        return None, None

    # ---------- 会话状态 ----------

    def has_token(self):
        return bool(self.token) and self.aes_key is not None

    def set_token(self, token, expire):
        self.token = token
        self.token_expire = int(expire)

    def clear(self):
        self.aes_key = None
        self.token = None
        self.token_expire = 0

    # ---------- 对外 ----------

    def encrypt_request(self, body_text: str):
        """返回 (headers, body_b64)。

        无 token：cm:1，RSA 模式，同时生成新 AES key。
        有 token：cm:2，沿用同一 key（实测服务端接受）。
        """
        plain = body_text.encode('utf8') if isinstance(body_text, str) else body_text
        if self.aes_key is None:
            self.aes_key = get_random_bytes(self.key_size)
        blob = self._gcm_encrypt(self.aes_key, plain)
        body = base64.b64encode(blob).decode('ascii')

        if self.has_token():
            return {'x-ima-cm': _MODE_AES, 'x-ima-ctk': self.token}, body

        rsa = PKCS1_OAEP.new(self.pub, hashAlgo=SHA256)
        ckey = base64.b64encode(rsa.encrypt(self.aes_key)).decode('ascii')
        return {'x-ima-cm': _MODE_RSA, 'x-ima-ckey': ckey}, body

    def decrypt_response(self, body_text: str) -> str:
        if not body_text:
            return ''
        if self.aes_key is None:
            raise ValueError('decrypt_response: 尚无 AES key（先发一次 encrypt_request）')
        blob = base64.b64decode(body_text)
        framing, pt = self._gcm_decrypt_candidates(self.aes_key, blob)
        if pt is None:
            raise ValueError('GCM tag 校验失败：key 不匹配或帧布局非 iv12/iv16+ct+tag')
        return pt.decode('utf8', 'ignore')

    # ---------- 离线解密工具（不依赖会话） ----------

    @staticmethod
    def try_offline(blob: bytes, keys):
        """给一串候选 AES key（16/32B），返回能通过 tag 的 (key, framing, pt) 列表。"""
        out = []
        for key in keys:
            if len(key) not in (16, 24, 32):
                continue
            fr, pt = ImaCipher._gcm_decrypt_candidates(key, blob)
            if pt is not None:
                out.append((key, fr, pt.decode('utf8', 'ignore')))
        return out


def load_har_plaintext(path=None):
    """把解密出的明文读成 dict（若文件存在）。"""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                '..', 'har_out', 'decrypted_media.json')
    if not os.path.exists(path):
        return None
    d = json.load(open(path, encoding='utf8'))
    return json.loads(d['plaintext']) if 'plaintext' in d else d
