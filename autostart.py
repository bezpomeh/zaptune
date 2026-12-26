# -*- coding: utf-8 -*-
"""ZapTune: автозагрузка при входе в Windows через планировщик заданий.

Создаёт задачу «ZapTune Autostart» (ONLOGON, HighestAvailable, InteractiveToken,
задержка 3 с, аргумент --autostart) — по аналогии с «ZapretGUI Autostart».
"""
from __future__ import annotations

import html
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TASK_NAME = "ZapTune Autostart"
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _run(args, timeout: int = 25):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                           creationflags=_CREATE_NO_WINDOW)
        raw = p.stdout or b""
        text = ""
        for enc in ("utf-8", "oem", "cp1251"):
            try:
                text = raw.decode(enc).strip()
                break
            except Exception:
                continue
        else:
            text = raw.decode("utf-8", "replace").strip()
        return p.returncode, text
    except Exception as e:  # noqa: BLE001
        return 1, f"{type(e).__name__}: {e}"


def _current_user() -> tuple:
    """(user_id, sid) текущего пользователя."""
    user = os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "")
    if not os.environ.get("USERNAME"):
        user = ""
    sid = ""
    try:
        rc, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], timeout=15)
        if rc == 0 and out.strip().startswith("S-1-"):
            sid = out.strip().splitlines()[-1].strip()
    except Exception:
        pass
    return user, sid


def _launch_command() -> tuple:
    """(command, arguments, working_dir) для автозапуска ZapTune."""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve()
        return str(exe), "--autostart", str(exe.parent)
    server = Path(__file__).resolve().parent / "server.py"
    pyw = Path(sys.executable).resolve().with_name("pythonw.exe")
    if not pyw.is_file():
        pyw = Path(sys.executable).resolve()
    return str(pyw), f'"{server}" --autostart', str(server.parent)


def build_task_xml() -> str:
    command, arguments, workdir = _launch_command()
    user, sid = _current_user()
    principal_user = sid or user
    trigger_user = f"\n      <UserId>{html.escape(user)}</UserId>" if user else ""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>ZapTune</Author>
    <Description>Автозапуск ZapTune при входе в Windows (фоновый режим, без окна)</Description>
    <URI>\\{html.escape(TASK_NAME)}</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{html.escape(principal_user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <Priority>5</Priority>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings>
      <StopOnIdleEnd>true</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>
    <AllowHardTerminate>true</AllowHardTerminate>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>{trigger_user}
      <Delay>PT3S</Delay>
    </LogonTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{html.escape(command)}</Command>
      <Arguments>{html.escape(arguments)}</Arguments>
      <WorkingDirectory>{html.escape(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


class AutostartManager:
    def __init__(self, log_cb=None, simulate: bool = False):
        self.log_cb = log_cb or (lambda level, msg: None)
        self.simulate = simulate
        self._cache = (0.0, None)
        self._sim_exists = False
        self._sim_cmd = ""

    def _query_xml(self):
        rc, out = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"], timeout=20)
        if rc == 0 and "<Task" in out:
            return out
        return None

    @staticmethod
    def _parse_command(xml_text: str) -> str:
        import re
        m = re.search(r"<Command>(.*?)</Command>", xml_text, re.S)
        a = re.search(r"<Arguments>(.*?)</Arguments>", xml_text, re.S)
        if not m:
            return ""
        cmd = html.unescape(m.group(1)).strip()
        args = html.unescape(a.group(1)).strip() if a else ""
        return (cmd + (" " + args if args else "")).strip()

    def status(self, force: bool = False) -> dict:
        now = time.time()
        # schtasks — не самый дешёвый вызов, а статус меняется редко: кэшируем на 60 с
        if not force and self._cache[1] is not None and now - self._cache[0] < 60.0:
            return dict(self._cache[1])
        if self.simulate:
            res = {"supported": True, "exists": self._sim_exists, "task": TASK_NAME,
                   "command": self._sim_cmd, "can_manage": True}
            self._cache = (now, res)
            return dict(res)
        xml_text = self._query_xml()
        exists = xml_text is not None
        command = self._parse_command(xml_text) if xml_text else ""
        res = {"supported": True, "exists": exists, "task": TASK_NAME, "command": command, "can_manage": True}
        self._cache = (now, res)
        return dict(res)

    def enable(self):
        if self.simulate:
            self._sim_exists = True
            self._sim_cmd = " ".join(_launch_command()[:2])
            self._cache = (0.0, None)
            self.log_cb("ok", f"Автозагрузка включена (симуляция): задача «{TASK_NAME}»")
            return True, ""
        xml_text = build_task_xml()
        tmp = Path(tempfile.gettempdir()) / "opencode" / "zaptune_task.xml"
        try:
            tmp.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(xml_text, encoding="utf-16")
        except Exception as e:  # noqa: BLE001
            return False, f"Не удалось подготовить XML задачи: {e}"
        rc, out = _run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(tmp), "/F"], timeout=30)
        try:
            tmp.unlink()
        except Exception:
            pass
        if rc != 0:
            low = out.lower()
            if "access is denied" in low or "отказано в доступе" in low:
                return False, "Нужны права администратора для создания задачи автозагрузки"
            return False, f"Планировщик заданий: {out[:240] or 'код ' + str(rc)}"
        self._cache = (0.0, None)
        st = self.status(force=True)
        if not st.get("exists"):
            return False, "Задача создана, но не найдена при проверке (обновите статус вручную)"
        self.cfg_command = st.get("command") or ""
        self.log_cb("ok", f"Автозагрузка включена: задача «{TASK_NAME}» будет запускать ZapTune при входе в Windows")
        return True, ""

    def disable(self):
        if self.simulate:
            self._sim_exists = False
            self._sim_cmd = ""
            self._cache = (0.0, None)
            self.log_cb("info", f"Автозагрузка выключена (симуляция): задача «{TASK_NAME}»")
            return True, ""
        st = self.status(force=True)
        if not st.get("exists"):
            self._cache = (0.0, None)
            return True, ""
        rc, out = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], timeout=25)
        if rc != 0:
            low = out.lower()
            if "access is denied" in low or "отказано в доступе" in low:
                return False, "Нужны права администратора для удаления задачи автозагрузки"
            return False, f"Планировщик заданий: {out[:240] or 'код ' + str(rc)}"
        self._cache = (0.0, None)
        self.log_cb("info", f"Автозагрузка выключена: задача «{TASK_NAME}» удалена")
        return True, ""

    def set_enabled(self, enabled: bool):
        return self.enable() if enabled else self.disable()
