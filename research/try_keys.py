import os
import base64, json, re, urllib.request, urllib.error
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from ima_collect import api as A

KB = os.environ.get('IMA_KB_ID', '')
MID = os.environ.get('IMA_SAMPLE_MEDIA_ID', 'MEDIA_ID')
s = A.load_session()
tok = s['IMA-TOKEN']


def candidates():
    # 从内存 dump 里取到的候选（自动重新扫一次也行，这里先用静态列表补全）
    import ctypes, ctypes.wintypes as wt

    class MBI(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                    ('AllocationProtect', wt.DWORD), ('RegionSize', ctypes.c_size_t),
                    ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD)]

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    import subprocess
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq ima.copilot.exe', '/FO', 'CSV'],
                         capture_output=True, text=True).stdout
    pids = [int(l.split(',')[1].strip('"')) for l in out.splitlines()[1:] if ',' in l]
    found = []
    for pid in pids:
        h = k32.OpenProcess(0x0410, False, pid)
        if not h: continue
        addr = 0; mbi = MBI()
        while addr < 0x7FFFFFFFFFFF:
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            base = mbi.BaseAddress or 0
            size, state, prot = mbi.RegionSize, mbi.State, mbi.Protect
            if not size: break
            if state == 0x1000 and prot in (0x02, 0x04, 0x20, 0x40, 0x80, 0x08) and size < 512*1024*1024:
                buf = ctypes.create_string_buffer(size); n = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(n)):
                    for m in re.finditer(rb'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA[A-Za-z0-9+/]{200,400}', buf.raw[:n.value]):
                        b = m.group()
                        if len(b) >= 372 and b not in found:
                            found.append(b)
            addr = base + size
        k32.CloseHandle(h)
    return found


def try_key(b64: bytes):
    try:
        pem = b'-----BEGIN PUBLIC KEY-----\n' + b64 + b'\n-----END PUBLIC KEY-----\n'
        pub = RSA.import_key(pem)
    except Exception:
        return None
    key = get_random_bytes(32)
    ckey = base64.b64encode(PKCS1_v1_5.new(pub).encrypt(key)).decode()
    iv = get_random_bytes(12)
    c = AES.new(key, AES.MODE_GCM, nonce=iv)
    ct, tag = c.encrypt_and_digest(json.dumps({'mediaId': MID, 'knowledgeBaseId': KB, 'scene': 4}).encode())
    body = base64.b64encode(iv + ct + tag).decode()
    req = urllib.request.Request('https://ima.qq.com/cgi-bin/s/file_manager/get_media', data=body.encode(), method='POST')
    req.add_header('Content-Type', 'text/plain')
    req.add_header('x-ima-cookie', A.cookie_string(s, tok))
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(A.bkn(tok)))
    req.add_header('x-ima-cm', '1')
    req.add_header('x-ima-ckey', ckey)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.headers.get('Trpc-Func-Ret'), r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Trpc-Func-Ret'), e.headers, e.read()
    except Exception as e:
        return -1, None, {}, str(e).encode()


cands = candidates()
print('候选公钥数:', len(cands))
for i, b in enumerate(cands):
    st, ret, hdrs, body = try_key(b)
    print(f'[{i:02d}] {b[:24].decode()}... -> {st} ret={ret}')
    if ret != '20005' or (st == 200 and body and body[:1] in b'{['):
        print('    ★ 命中！', body[:200])
