"""扫描 ima 进程内存，寻找加密会话 token 与 AES 密钥候选。"""
import ctypes, ctypes.wintypes as wt, re, subprocess, base64, os


class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                ('AllocationProtect', wt.DWORD), ('RegionSize', ctypes.c_size_t),
                ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD)]


k32 = ctypes.WinDLL('kernel32', use_last_error=True)


def pids():
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq ima.copilot.exe', '/FO', 'CSV'],
                         capture_output=True, text=True).stdout
    return [int(l.split(',')[1].strip('"')) for l in out.splitlines()[1:] if ',' in l]


def regions(pid):
    h = k32.OpenProcess(0x0410, False, pid)
    if not h:
        return
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFFFFFF:
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base = mbi.BaseAddress or 0
        size, state, prot = mbi.RegionSize, mbi.State, mbi.Protect
        if not size:
            break
        if state == 0x1000 and prot in (0x02, 0x04, 0x20, 0x40, 0x80, 0x08) and size < 512 * 1024 * 1024:
            buf = ctypes.create_string_buffer(size)
            n = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(n)):
                yield base, buf.raw[:n.value]
        addr = base + size
    k32.CloseHandle(h)


PATTERNS = {
    'ctk_header': re.compile(rb'x-ima-ctk[^\x00]{0,200}', re.I),
    'ctk_value': re.compile(rb'["\']?x_ima_ctk["\']?\s*[:=]\s*["\']?([A-Za-z0-9+/=_\-]{16,200})', re.I),
    'ima_cm': re.compile(rb'["\']?x_ima_cm["\']?\s*[:=]\s*["\']?(\d)', re.I),
    'ctk_expire': re.compile(rb'x-ima-ctk-expire[^\x00]{0,80}', re.I),
    'aes_hex': re.compile(rb'["\']?(?:aes|AES)[_-]?(?:key|KEY)["\']?\s*[:=]\s*["\']?([0-9a-fA-F]{32,64})'),
}

if __name__ == '__main__':
    for pid in pids():
        for base, data in regions(pid):
            for name, pat in PATTERNS.items():
                for m in pat.finditer(data):
                    s = m.group()
                    print(f'[{pid}] 0x{base + m.start():x} {name}: {s[:160]!r}')
