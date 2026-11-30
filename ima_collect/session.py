"""
Step 1 —— 从 ima.copilot 本地 Chromium 存储中提取会话票据。

适用：ima.copilot PC 客户端（基于 Chromium 内核）。
产出：session.json，包含 IMA-UID / IMA-TOKEN / IMA-REFRESH-TOKEN 等。

前置：关闭 ima.copilot（否则 Cookies 被独占锁定）。
"""
import sqlite3, shutil, os, json, base64, ctypes, ctypes.wintypes as wt, hashlib, tempfile

PROFILE = os.environ.get('IMA_PROFILE_DIR') or os.path.join(
    os.environ.get('LOCALAPPDATA', ''), 'ima.copilot', 'User Data', 'Default')
LOCAL_STATE = os.environ.get('IMA_LOCAL_STATE') or os.path.join(
    os.environ.get('LOCALAPPDATA', ''), 'ima.copilot', 'User Data', 'Local State')
EXT_COOKIES = os.path.join(PROFILE, 'Extension Cookies')
from .paths import SESSION_FILE as OUT


class DATA_BLOB(ctypes.Structure):
    _fields_ = [('cbData', wt.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]


def dpapi_unprotect(data: bytes) -> bytes:
    """用 Windows DPAPI 解密 Chromium 的 AES 主密钥。"""
    buf = ctypes.create_string_buffer(data)
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError('CryptUnprotectData 失败')
    out = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    return out


def get_aes_key() -> bytes:
    ls = json.load(open(LOCAL_STATE, encoding='utf8'))
    enc = base64.b64decode(ls['os_crypt']['encrypted_key'])
    assert enc[:5] == b'DPAPI', '主密钥格式非 DPAPI'
    return dpapi_unprotect(enc[5:])


def decrypt_cookie(enc: bytes, key: bytes, host: str) -> str:
    """Chromium v10/v11：AES-256-GCM，值前缀为 SHA256(host_key)。"""
    if enc[:3] in (b'v10', b'v11'):
        from Crypto.Cipher import AES
        nonce, payload = enc[3:15], enc[15:]
        raw = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(
            payload[:-16], payload[-16:])
    else:
        raw = enc
    prefix = hashlib.sha256(host.encode()).digest()
    return (raw[32:] if raw[:32] == prefix else raw).decode('utf8', 'ignore')


def main():
    if not os.path.exists(EXT_COOKIES):
        raise SystemExit('未找到 Extension Cookies，请确认路径')
    tmp = os.path.join(tempfile.gettempdir(), 'ima_ext_cookies.db')
    shutil.copy(EXT_COOKIES, tmp)
    key = get_aes_key()
    con = sqlite3.connect(tmp)
    out = {}
    for host, name, enc in con.execute('select host_key, name, encrypted_value from cookies'):
        out[name] = decrypt_cookie(enc, key, host)
    con.close()

    need = ['IMA-UID', 'IMA-TOKEN', 'IMA-REFRESH-TOKEN', 'IMA-GUID', 'UID-TYPE']
    missing = [k for k in need if not out.get(k)]
    if missing:
        raise SystemExit(f'缺少字段: {missing}（可能未登录或票据未刷新，请打开 ima 应用登录后再跑）')

    out.setdefault('UID-TYPE', '2')
    json.dump(out, open(OUT, 'w', encoding='utf8'), ensure_ascii=False, indent=1)
    print('已写出', OUT)
    for k in need:
        v = out.get(k, '')
        print(f'  {k}: {v[:24]}{"..." if len(v) > 24 else ""} (len={len(v)})')


if __name__ == '__main__':
    main()
