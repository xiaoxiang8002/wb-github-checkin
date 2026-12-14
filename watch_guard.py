# -*- coding: utf-8 -*-
"""后台守卫：自动捕获当前登录 WorkBuddy 账号的新 token 并推送到 GitHub Secret。

问题背景：
  续期脚本一次只能扫当前登录账号的 Bearer token。用户用 2/3/4 号时没法跟主号
  对话，切回主号后那个号的 token 就从内存消失，导致无法续期。

机制：
  常驻进程每 15 秒扫一次内存。发现比累积池更新的 Bearer token（exp 增加 >1 天）
  就合并推送。累积池保存在 watched_accounts.json，逐个账号累积，避免把已刷新
  的账号回退成旧 token。用户把每个号各登录一遍（停留十几秒）即可全部刷新。

状态文件：
  watched_accounts.json   累积的 4 账号 Bearer 凭证池（旧方案，保留兼容）
  watched_refresh.json    累积的 Offline refresh_token 池（长效，根治方案）
  guard_status.json       最近扫描/推送状态（便于排查）

长效方案：Offline token（typ=Offline，30 天）可重复调 /v2/plugin/auth/token/refresh
换 28 天 Bearer，云端 Actions 自己刷新，彻底不依赖本机。守卫负责把每个登录账号的
Offline token 抓到 watched_refresh.json 并推送 Secret WB_REFRESH_TOKENS。
"""
import datetime as dt
import json
import re
import sys
import time
from pathlib import Path

import renew_github as R

HERE = Path(__file__).resolve().parent
POOL = HERE / "watched_accounts.json"
REFRESH_POOL = HERE / "watched_refresh.json"
STATUS = HERE / "guard_status.json"
LOG = HERE / "guard.log"
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}")
UID_NAMES = {
    "38dbf192": "主号",
    "b13dbef0": "账号2",
    "f81c84a9": "账号3",
    "f93f7f15": "账号4",
}
INTERVAL = 15          # 扫描间隔秒
NEW_TOKEN_MARGIN = 86400  # exp 增加超过 1 天视为新 token


def log(msg):
    line = "[%s] %s" % (dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def write_status(**kw):
    d = {"updated_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    d.update(kw)
    try:
        STATUS.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def load_pool():
    """优先读累积池；首次回退到源文件。"""
    if POOL.exists():
        try:
            arr = json.loads(POOL.read_text(encoding="utf-8"))
            if isinstance(arr, list) and arr:
                return arr
        except Exception as e:
            log("读取累积池失败：%r" % e)
    return R.load_source(str(R.SOURCE_DEFAULT))


def exp_of(token):
    try:
        return float(R.jwt_payload(str(token)).get("exp") or 0)
    except Exception:
        return 0.0


def probe_valid(token, uid):
    """轻量探活：非 401 即视为有效（400/10001 已签到 也说明 token 被服务端接受）。"""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(
        R.DEFAULT_ENDPOINT + "/v2/billing/meter/checkin-activity-status",
        method="GET",
        headers={"authorization": "Bearer " + token,
                 "x-user-id": str(uid), "accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            r.read()
            return r.status != 401
    except urllib.error.HTTPError as e:
        return e.code != 401
    except Exception:
        return False  # 网络错误保守跳过


def harvest_validated():
    """扫描全部 Bearer，按 uid 分组，实测选有效 token。返回 ({uid:(exp,token)}, 候选数)。"""
    tokens = set()
    for pid in R.workbuddy_pids():
        try:
            tokens |= R.scan_pid(pid)
        except Exception:
            pass
    by_uid = {}
    now = __import__("time").time()
    for t in tokens:
        p = R.jwt_payload(t)
        if p.get("typ") != "Bearer":
            continue
        exp = p.get("exp") or 0
        if not (now < exp < now + 400 * 86400):
            continue
        uid = str(p.get("sub") or "")
        if not uid:
            continue
        by_uid.setdefault(uid, []).append((p.get("iat") or 0, exp, t))

    best = {}
    for uid, cands in by_uid.items():
        # 按 iat 从新到旧逐个探活，取第一个有效的
        for iat, exp, t in sorted(cands, key=lambda x: -x[0]):
            if probe_valid(t, uid):
                best[uid] = (exp, t)
                break
        else:
            log("账号 %s 的 %d 个 token 全部探活失败（401/网络）" % (uid[:8], len(cands)))
    return best, len(tokens)


def load_refresh_pool():
    if REFRESH_POOL.exists():
        try:
            arr = json.loads(REFRESH_POOL.read_text(encoding="utf-8"))
            if isinstance(arr, list):
                return arr
        except Exception as e:
            log("读取 refresh 池失败：%r" % e)
    return []


def save_refresh_pool(accounts):
    REFRESH_POOL.write_text(json.dumps(accounts, ensure_ascii=False, indent=2), encoding="utf-8")


def scan_all_jwts():
    """扫 WorkBuddy 进程内存，返回所有 JWT 字符串（含 Offline/Bearer）。"""
    import ctypes, ctypes.wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = wt.HANDLE
    k.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    k.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                 ctypes.POINTER(R.MBI), ctypes.c_size_t]
    k.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k.CloseHandle.argtypes = [wt.HANDLE]
    found = set()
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
                        for mm in JWT_RE.finditer(buf.raw[:got.value]):
                            found.add(mm.group(0).decode("ascii", "replace"))
                addr = (m.BaseAddress or addr) + size
        except Exception:
            pass
        finally:
            k.CloseHandle(h)
    return found


def harvest_offline():
    """返回 {uid: refresh_token}，只收 typ=Offline 且未过期的。"""
    now = time.time()
    best = {}
    for t in scan_all_jwts():
        p = R.jwt_payload(t)
        if p.get("typ") != "Offline":
            continue
        exp = p.get("exp") or 0
        if exp <= now:
            continue
        uid = str(p.get("sub") or "")
        if not uid:
            continue
        iat = p.get("iat") or 0
        if uid not in best or iat > best[uid][0]:
            best[uid] = (iat, exp, t)
    return {uid: v[2] for uid, v in best.items()}


def push_refresh_secret(accounts, repo):
    payload = json.dumps(accounts, ensure_ascii=False)
    cmd = ["gh", "secret", "set", "WB_REFRESH_TOKENS"]
    if repo:
        cmd += ["--repo", repo]
    r = __import__("subprocess").run(
        cmd, input=payload, capture_output=True, text=True, timeout=60,
        encoding="utf-8", env=R.net_env())
    if r.returncode != 0:
        log("推送 WB_REFRESH_TOKENS 失败：" + (r.stderr.strip() or r.stdout.strip()))
        return False
    return True


def sync_refresh_tokens(repo):
    """抓 Offline token，按 uid 累积并推送 WB_REFRESH_TOKENS。"""
    pool = load_refresh_pool()
    known = {str(a.get("user_id")): a for a in pool}
    harvested = harvest_offline()
    changed = False
    for uid, rt in harvested.items():
        old = known.get(uid)
        old_iat = R.jwt_payload(old.get("refresh_token", "")).get("iat", 0) if old else 0
        new_iat = R.jwt_payload(rt).get("iat", 0)
        if not old or new_iat > old_iat:
            exp = R.jwt_payload(rt).get("exp", 0)
            known[uid] = {
                "name": (old or {}).get("name") or UID_NAMES.get(uid[:8], "账号" + uid[:8]),
                "user_id": uid,
                "refresh_token": rt,
                "endpoint": R.DEFAULT_ENDPOINT,
                "expires_at": dt.datetime.fromtimestamp(exp, dt.timezone.utc).isoformat(),
            }
            changed = True
    if not changed:
        return []
    accounts = list(known.values())
    if push_refresh_secret(accounts, repo):
        save_refresh_pool(accounts)
        names = [a.get("name") for a in accounts if str(a.get("user_id")) in harvested]
        log("推送 WB_REFRESH_TOKENS 成功（%d 个账号，新增：%s）"
            % (len(accounts), ", ".join(names)))
        return names
    return []


def pool_exp(pool, uid):
    for a in pool:
        au = str(a.get("user_id") or R.jwt_payload(str(a.get("token", ""))).get("sub", ""))
        if au == uid:
            return exp_of(a.get("token"))
    return 0.0


def save_pool(accounts):
    POOL.write_text(json.dumps(accounts, ensure_ascii=False, indent=2), encoding="utf-8")


def main():
    log("守卫启动")
    time.sleep(4)  # 等网络/环境就绪
    if not R.require_gh_auth():
        log("gh 未登录，守卫退出")
        write_status(error="gh 未登录")
        return 1
    repo = R.resolve_repo("")
    if not repo:
        log("无法确定仓库")
        write_status(error="无法确定仓库")
        return 1
    write_status(repo=repo, state="watching")
    log("监听中 repo=%s" % repo)

    while True:
        try:
            # 长效方案：抓 Offline refresh token 推独立 Secret（一次入库，长期自续）
            sync_refresh_tokens(repo)
            # 旧方案兼容：继续维护 Bearer 池（WB_ACCOUNTS）
            pool = load_pool()
            harvested, scanned = harvest_validated()
            fresh = {}
            for uid, (exp, tok) in harvested.items():
                old = pool_exp(pool, uid)
                if exp > old + NEW_TOKEN_MARGIN:
                    fresh[uid] = exp

            if fresh:
                names = []
                for a in pool:
                    au = str(a.get("user_id") or R.jwt_payload(str(a.get("token", ""))).get("sub", ""))
                    if au in fresh:
                        names.append(a.get("name", au[:8]))
                log("发现新 token：%s" % (", ".join(names) or ",".join(fresh)))
                accounts, _ = R.build_accounts(harvested, pool)
                if accounts:
                    ok = R.push_secret(accounts, repo)
                    if ok:
                        save_pool(accounts)
                        R.keepalive()
                        log("推送成功，%d 个账号" % len(accounts))
                        write_status(repo=repo, state="watching",
                                     last_push=", ".join(names),
                                     accounts=len(accounts),
                                     scanned=scanned)
                    else:
                        log("推送失败，稍后重试")
                        write_status(repo=repo, state="push_failed", scanned=scanned)
                write_status(repo=repo, state="watching", scanned=scanned,
                             seen_uids=list(harvested.keys()))
            else:
                write_status(repo=repo, state="watching", scanned=scanned,
                             seen_uids=list(harvested.keys()))
        except Exception as e:
            log("异常：%r" % e)
            write_status(state="error", error=repr(e)[:200])
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main())
