"""从 ima 当前进程的 Cookies 内存/落盘组合里捞最新 IMA-TOKEN。

背景：Extension Cookies sqlite 文件 mtime 停在 11-28 20:18（HAR 抓包前后），
但客户端今天仍然在线，说明 token 落在未 flush 的页缓存或 --user-data-dir 变了。
策略：
  1. 扫所有候选 user-data-dir 的 Cookies/Extension Cookies（含 -journal/-wal）
  2. 扫主进程 + 网络进程内存里的 IMA-TOKEN=（176 字符 base64）和 IMA-GUID
  3. 用每个候选 token 打一次 get_knowledge_list，code==0 即为活票据
"""
import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from .paths import SESSION_FILE as _SESSION_FILE_LIVE

import ctypes
import ctypes.wintypes as wt


# ---------- 1. 候选 cookie 库 ----------

def candidate_dirs():
    base = os.path.expandvars(r'%LOCALAPPDATA%\ima.copilot')
    out = [os.path.join(base, 'User Data', 'Default'),
           os.path.join(base, 'User Data', 'Default', 'Network'),
           os.path.join(base, 'User Data', 'Profile 1'),
           ]
    # 全部 profile / 已知 tencent 目录
    for root, dirs, files in os.walk(base):
        for f in files:
            if f in ('Cookies', 'Extension Cookies'):
                out.append(root)
    return sorted(set(out))


def dpapi_unprotect(data: bytes) -> bytes:
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [('cbData', wt.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data)
    bi = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    bo = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(bi), None, None, None, None, 0, ctypes.byref(bo)):
        raise OSError('DPAPI fail')
    out = ctypes.string_at(bo.pbData, bo.cbData)
    ctypes.windll.kernel32.LocalFree(bo.pbData)
    return out


def master_key():
    base = os.path.expandvars(r'%LOCALAPPDATA%\ima.copilot')
    for ls in (os.path.join(base, 'User Data', 'Local State'),
               os.path.join(base, 'Local State')):
        if os.path.exists(ls):
            j = json.load(open(ls, encoding='utf8'))
            enc = base64.b64decode(j['os_crypt']['encrypted_key'])
            assert enc[:5] == b'DPAPI'
            return dpapi_unprotect(enc[5:])
    raise SystemExit('no Local State')


def decrypt_cookie(enc: bytes, key: bytes, host: str) -> str:
    if enc[:3] in (b'v10', b'v11'):
        from Crypto.Cipher import AES
        nonce, payload = enc[3:15], enc[15:]
        raw = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(payload[:-16], payload[-16:])
    else:
        raw = enc
    prefix = hashlib.sha256(host.encode()).digest()
    return (raw[32:] if raw[:32] == prefix else raw).decode('utf8', 'ignore')


def cookies_from_disk():
    key = master_key()
    found = {}
    for d in candidate_dirs():
        for fn in ('Cookies', 'Extension Cookies'):
            p = os.path.join(d, fn)
            if not os.path.exists(p) or os.path.getsize(p) == 0:
                continue
            tmp = os.path.join(tempfile.gettempdir(), 'ima_c_' + hashlib.md5(p.encode()).hexdigest() + '.db')
            try:
                shutil.copy(p, tmp)
            except Exception as e:
                print('copy fail', p, e); continue
            try:
                con = sqlite3.connect(tmp)
                rows = con.execute(
                    'select host_key,name,encrypted_value,last_access_utc from cookies').fetchall()
                con.close()
            except Exception as e:
                print('sqlite fail', p, e); continue
            for host, name, enc, ts in rows:
                if name in ('IMA-TOKEN', 'IMA-REFRESH-TOKEN', 'IMA-UID', 'IMA-GUID'):
                    try:
                        v = decrypt_cookie(enc, key, host)
                    except Exception:
                        continue
                    found.setdefault(name, []).append({'file': p, 'ts': ts, 'val': v})
    return found


# ---------- 2. 内存扫描 ----------

class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                ('AllocationProtect', wt.DWORD), ('RegionSize', ctypes.c_size_t),
                ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD)]


K32 = ctypes.WinDLL('kernel32', use_last_error=True)


def pids():
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq ima.copilot.exe', '/FO', 'CSV'],
                         capture_output=True, text=True).stdout
    rows = []
    for l in out.splitlines()[1:]:
        if ',' in l:
            pid = int(l.split(',')[1].strip('"'))
            mem = l.split(',')[4].strip('"').replace(',', '').replace(' K', '').replace(' K', '').strip()
            rows.append((pid, mem))
    return [p for p, _ in rows]


def mem_tokens(pid):
    h = K32.OpenProcess(0x0410, False, pid)
    if not h:
        return []
    hits = []
    addr = 0
    mbi = MBI()
    TOK = re.compile(rb'IMA-TOKEN=([A-Za-z0-9+/=]{150,250})')
    REF = re.compile(rb'IMA-REFRESH-TOKEN=([A-Za-z0-9+/=]{150,250})')
    while addr < 0x7FFFFFFFFFFF:
        if not K32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base = mbi.BaseAddress or 0
        size, state, prot = mbi.RegionSize, mbi.State, mbi.Protect
        if not size:
            break
        if state == 0x1000 and prot in (0x02, 0x04, 0x20, 0x40, 0x80, 0x08) and size < 512 * 1024 * 1024:
            buf = ctypes.create_string_buffer(size)
            n = ctypes.c_size_t(0)
            if K32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(n)):
                data = buf.raw[:n.value]
                for m in TOK.finditer(data):
                    hits.append(('IMA-TOKEN', m.group(1).decode()))
                for m in REF.finditer(data):
                    hits.append(('IMA-REFRESH-TOKEN', m.group(1).decode()))
        addr = base + size
    K32.CloseHandle(h)
    return hits


# ---------- 3. 验证 ----------

def bkn(tok):
    h = 5381
    for ch in tok:
        h = ((h * 33) + ord(ch)) & 0xFFFFFFFF
    return h & 0x7FFFFFFF


def probe(tok, uid='IMA_UID_PLACEHOLDER', guid='IMA_GUID_PLACEHOLDER', ref=''):
    import urllib.request, urllib.error
    ck = '; '.join([
        'PLATFORM=H5', 'CLIENT-TYPE=256021', 'WEB-VERSION=5.24.4',
        f'IMA-GUID={guid}', f'IMA-UID={uid}', f'IMA-TOKEN={tok}',
        f'IMA-REFRESH-TOKEN={ref}', 'UID-TYPE=2', 'TOKEN-TYPE=14'])
    body = json.dumps({'sort_type': 9, 'need_default_cover': True,
                       'knowledge_base_id': os.environ.get('IMA_KB_ID', ''),
                       'cursor': '', 'limit': 50, 'version': '', 'ext_info': {}}).encode()
    req = urllib.request.Request(
        'https://ima.qq.com/cgi-bin/knowledge_tab_reader/get_knowledge_list',
        data=body, method='POST')
    req.add_header('content-type', 'application/json')
    req.add_header('x-ima-cookie', ck)
    req.add_header('from_browser_ima', '1')
    req.add_header('x-ima-bkn', str(bkn(tok)))
    req.add_header('extension_version', '5.24.4')
    req.add_header('origin', 'chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi')
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            d = json.loads(r.read().decode('utf8'))
            return r.status, d.get('code'), d
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode('utf8')).get('code'), None
        except Exception:
            return e.code, None, None
    except Exception as e:
        return -1, str(e), None


def main():
    cands = []
    disk = cookies_from_disk()
    for name in ('IMA-TOKEN',):
        for rec in disk.get(name, []):
            cands.append(('disk:' + rec['file'], rec['val']))
    guid = (disk.get('IMA-GUID') or [{}])[0].get('val', 'IMA_GUID_PLACEHOLDER')
    uid = (disk.get('IMA-UID') or [{}])[0].get('val', 'IMA_UID_PLACEHOLDER')
    ref = (disk.get('IMA-REFRESH-TOKEN') or [{}])[0].get('val', '')
    for pid in pids():
        for name, val in mem_tokens(pid):
            if name == 'IMA-TOKEN':
                cands.append((f'mem:{pid}', val))
            elif name == 'IMA-REFRESH-TOKEN' and not ref:
                ref = val
    # 去重
    seen = set()
    uniq = []
    for src, v in cands:
        if v in seen:
            continue
        seen.add(v)
        uniq.append((src, v))
    print(f'候选 token {len(uniq)} 个，guid={guid} uid={uid}')
    for src, tok in uniq:
        st, code, d = probe(tok, uid=uid, guid=guid, ref=ref)
        print(f'  {src[:60]:60s} len={len(tok)} -> http={st} code={code}')
        if code == 0:
            print('  ★ 活票据:', tok)
            json.dump({'IMA-GUID': guid, 'IMA-TOKEN': tok,
                       'IMA-REFRESH-TOKEN': ref, 'IMA-UID': uid, 'UID-TYPE': '2'},
                      open(_SESSION_FILE_LIVE, 'w', encoding='utf8'),
                      ensure_ascii=False, indent=1)
            print('已写出 session.json')
            return
    print('无活票据')


if __name__ == '__main__':
    main()
