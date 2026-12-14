' WorkBuddy token 守卫 - 开机自启（无窗口）
' 每 15 秒扫描当前登录账号的 Bearer token，发现新的自动推送到 GitHub Secret
Option Explicit
Dim ws, py, script, wd, cmd
Set ws = CreateObject("WScript.Shell")
py = "C:\Users\77843\AppData\Local\Programs\Python\Python312\pythonw.exe"
script = "D:\Work\wb-github-checkin\watch_guard.py"
wd = "D:\Work\wb-github-checkin"
cmd = """" & py & """ -B """ & script & """"
ws.CurrentDirectory = wd
' 0 = 隐藏窗口, False = 不等待
ws.Run cmd, 0, False
