"""临时测试：抓主号 Offline token 注入 WB_ACCOUNTS，跑改造后的 checkin.py。跑完即删。"""
import sys, ctypes, ctypes.wintypes as wt, re, json, os, subprocess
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

rt = None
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
                            rt = t
                            break
            if rt:
                break
            addr = (m.BaseAddress or addr) + size
    finally:
        k.CloseHandle(h)
    if rt:
        break

if not rt:
    print("NO_OFFLINE")
    sys.exit(1)
print("抓到主号 Offline token，注入 WB_ACCOUNTS 跑 checkin.py")
env = dict(os.environ)
env["WB_ACCOUNTS"] = json.dumps(
    [{"name": "主号", "refresh_token": rt, "endpoint": "https://www.workbuddy.cn"}],
    ensure_ascii=False)
env["WB_FAIL_ON_ERROR"] = "0"
env["WB_NOTIFY_ON_SUCCESS"] = "0"
r = subprocess.run([sys.executable, "checkin.py"], env=env,
                   capture_output=True, text=True, timeout=180)
print("RC=", r.returncode)
print(r.stdout[-3000:])
if r.stderr:
    print("STDERR:", r.stderr[-1000:])
