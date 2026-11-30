"""在 ima.copilot 进程内存中扫描 RSA 公钥（PEM / DER）。"""
import ctypes, ctypes.wintypes as wt, re, sys, base64

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_READABLE = (0x02, 0x04, 0x20, 0x40, 0x80, 0x08)


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p),
                ('AllocationBase', ctypes.c_void_p),
                ('AllocationProtect', wt.DWORD),
                ('RegionSize', ctypes.c_size_t),
                ('State', wt.DWORD),
                ('Protect', wt.DWORD),
                ('Type', wt.DWORD)]


def find_pids(name='ima.copilot.exe'):
    import subprocess
    out = subprocess.run(['tasklist', '/FI', f'IMAGENAME eq {name}', '/FO', 'CSV'],
                         capture_output=True, text=True).stdout
    return [int(l.split(',')[1].strip('"')) for l in out.splitlines()[1:] if l.count(',') >= 1]


def scan(pid):
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return None
    hits = []
    addr = 0
    mbi = MEMORY_BASIC_INFORMATION()
    max_addr = 0x7FFFFFFFFFFF
    while addr < max_addr:
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base = mbi.BaseAddress or 0
        size, state, prot = mbi.RegionSize, mbi.State, mbi.Protect
        if not size:
            break
        if state == MEM_COMMIT and prot in PAGE_READABLE and size < 512 * 1024 * 1024:
            buf = ctypes.create_string_buffer(size)
            n = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(n)):
                data = buf.raw[:n.value]
                for m in re.finditer(rb'-----BEGIN PUBLIC KEY-----(.{60,3000}?)-----END PUBLIC KEY-----', data, re.S):
                    body = m.group(1).strip()
                    if b'MII' in body:
                        hits.append(base + m.start())
                        print(f'[pid {pid}] PEM @ 0x{base+m.start():x} len {len(body)}')
                        print(body.decode('ascii', 'ignore')[:120])
                        print()
                for m in re.finditer(rb'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA[A-Za-z0-9+/]{200,400}', data):
                    print(f'[pid {pid}] B64 @ 0x{base+m.start():x} len {len(m.group())}')
                    print(m.group()[:120].decode('ascii', 'ignore'))
                    print()
        addr = base + size
    k32.CloseHandle(h)
    return hits


if __name__ == '__main__':
    pids = find_pids()
    print('进程:', pids)
    for pid in pids:
        scan(pid)
