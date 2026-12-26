# -*- coding: utf-8 -*-
"""ZapTune: значок в системном трее (pystray + Pillow).

Приложение продолжает работать в трее, даже когда окно (Edge/Chrome --app) закрыто.
Меню: открыть окно, статус, запустить/остановить автоподбор, автозагрузка Windows, выход.
"""
from __future__ import annotations

import threading
from pathlib import Path


def _fallback_image(Image):
    """Простая иконка-молния, если icon.ico недоступен."""
    from PIL import ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([2, 2, 62, 62], radius=14, fill=(76, 108, 240, 255))
    d.polygon([(36, 8), (18, 36), (30, 36), (26, 56), (46, 27), (34, 27)], fill=(255, 255, 255, 255))
    return img


class TrayManager:
    def __init__(self, engine, url: str, open_window_fn, on_exit, icon_path: Path | None = None):
        self.engine = engine
        self.url = url
        self.open_window_fn = open_window_fn
        self.on_exit = on_exit
        self.icon_path = Path(icon_path) if icon_path else None
        self.icon = None
        self._thread = None
        self.error = ""
        self.available = False

    # ----- menu callbacks -----
    def _status_text(self, item=None) -> str:
        try:
            eng = self.engine
            tun = eng.state["tuning"]
            if tun.get("running"):
                total = tun.get("total") or "?"
                return f"Подбор: {tun.get('current_index', 0) + 1}/{total}"
            active = eng.state["status"].get("active_id")
            if active:
                cand = eng._cand(active)
                if active == "orchestra":
                    name = "Оркестратор Zapret (официальный)"
                else:
                    name = cand["name"] if cand else active
                if len(name) > 34:
                    name = name[:33] + "…"
                return f"Стратегия: {name}"
            return "Стратегия не выбрана"
        except Exception:
            return "ZapTune"

    def _tuning_text(self, item=None) -> str:
        try:
            return "Остановить подбор" if self.engine.state["tuning"].get("running") else "Запустить автоподбор"
        except Exception:
            return "Автоподбор"

    def _engine_running(self) -> bool:
        try:
            eng = self.engine
            if eng.state["status"].get("engine_off"):
                return False
            return bool(eng.winws.is_running())
        except Exception:
            return False

    def _engine_text(self, item=None) -> str:
        return "Остановить движок" if self._engine_running() else "Запустить движок"

    def _on_engine(self, icon, item):
        try:
            eng = self.engine
            if self._engine_running():
                eng.stop_engine()
            else:
                eng.start_engine()
        except Exception:
            pass

    def _on_open(self, icon, item):
        try:
            self.open_window_fn()
        except Exception:
            pass

    def _on_tune(self, icon, item):
        try:
            eng = self.engine
            if eng.state["tuning"].get("running"):
                eng.stop_tuning()
            else:
                eng.start_tuning(reason="manual")
        except Exception:
            pass

    def _on_autostart(self, icon, item):
        try:
            exists = bool(self.engine.autostart.status(force=True).get("exists"))
            self.engine.autostart.set_enabled(not exists)
        except Exception:
            pass

    def _autostart_checked(self, item=None) -> bool:
        try:
            return bool(self.engine.autostart.status().get("exists"))
        except Exception:
            return False

    def _on_exit(self, icon, item):
        try:
            icon.stop()
        except Exception:
            pass
        try:
            threading.Thread(target=self.on_exit, daemon=True).start()
        except Exception:
            pass

    def start(self) -> bool:
        try:
            import pystray
            from PIL import Image
        except Exception as e:  # noqa: BLE001
            self.error = f"pystray/Pillow недоступны: {e}"
            return False
        try:
            if self.icon_path and self.icon_path.is_file():
                img = Image.open(str(self.icon_path))
                img.load()
            else:
                img = _fallback_image(Image)
        except Exception:
            img = _fallback_image(Image)
        try:
            menu = pystray.Menu(
                pystray.MenuItem("Открыть ZapTune", self._on_open, default=True),
                pystray.MenuItem(self._status_text, None, enabled=False),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(self._tuning_text, self._on_tune),
                pystray.MenuItem(self._engine_text, self._on_engine),
                pystray.MenuItem("Автозагрузка при входе в Windows", self._on_autostart, checked=self._autostart_checked),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Выход", self._on_exit),
            )
            self.icon = pystray.Icon("ZapTune", img, "ZapTune", menu)
            self._thread = threading.Thread(target=self._run, name="zaptune-tray", daemon=True)
            self._thread.start()
            self.available = True
            return True
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"
            return False

    def _run(self):
        try:
            self.icon.run()
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"

    def stop(self):
        self.available = False
        try:
            if self.icon is not None:
                self.icon.stop()
        except Exception:
            pass
