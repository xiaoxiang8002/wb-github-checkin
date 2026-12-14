"""临时探针：验证同一个 Offline token 能否连续 refresh 多次（决定是否需要回写 Secret）。"""
import ctypes, ctypes.wintypes as wt, re, sys, urllib.request, json
sys.path.insert(0, "D:/Work/wb-github-checkin")
import renew_github as R

jwt = re.compile(rb"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}")
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.restype = wt.HANDLE
k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(R.MBI), ctypes.c_size_t]
k.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.CloseHandle.argtypes = [wt.HANDLE]

offline = None
for pid in R.workbuddy_pids():
    h = k.OpenProcess(0x0400 | 0x0010, False, pid)
    if not h:
        continue
    addr, total = 0, 0
    try:
        while addr < 0x7FFFFFFF0000 and total < 900 * 1024 * 1024:
            m = R.MBI()
            if not k.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(m), ctypes.sizeof(m)):
                break
            size = m.RegionSize
            if size == 0:
                break
            if (m.State == 0x1000 and (m.Protect & 0xFF) in R.READABLE
                    and not (m.Protect & 0x100) and size < 64 * 1024 * 1024):
                buf = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                if k.ReadProcessMemory(h, ctypes.c_void_p(m.BaseAddress or addr), buf,
                                       size, ctypes.byref(got)) and got.value:
                    total += got.value
                    for mm in jwt.finditer(buf.raw[:got.value]):
                        t = mm.group(0).decode("ascii", "replace")
                        if R.jwt_payload(t).get("typ") == "Offline":
                            offline = t
                            break
            if offline:
                break
            addr = (m.BaseAddress or addr) + size
    finally:
        k.CloseHandle(h)
    if offline:
        break

if not offline:
    print("未找到 Offline token")
    sys.exit(1)

def do_refresh(token, label):
    req = urllib.request.Request(
        "https://www.workbuddy.cn/v2/plugin/auth/token/refresh", data=b"{}", method="POST",
        headers={"X-Refresh-Token": token, "X-Auth-Refresh-Source": "plugin",
                 "content-type": "application/json", "accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            c = r.status
            d = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        c = e.code
        d = {}
    except Exception as e:
        c = "ERR"
        d = {}
    ok = bool((d.get("data") or {}).get("accessToken"))
    print("  %s -> HTTP %s code=%s 有新Bearer=%s" % (label, c, d.get("code"), ok))
    return ok

print("同一 Offline token 连续 refresh 3 次:")
for i in range(1, 4):
    do_refresh(offline, "第%d次(原始token)" % i)
