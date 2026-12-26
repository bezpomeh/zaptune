# -*- coding: utf-8 -*-
"""ZapTune: нативное окно приложения (pywebview + WebView2) вместо вкладки браузера.

* окно — обычное desktop-приложение (заголовок, иконка, размеры), без адресной строки и вкладок;
* закрытие окна сворачивает ZapTune в трей (окно скрывается, приложение продолжает работать);
* «Выход» в трее закрывает окно по-настоящему и завершает сервер/движок.
Если pywebview/WebView2 недоступны, server.py откатывается на окно Edge/Chrome --app или браузер.
"""
from __future__ import annotations


class DesktopApp:
    def __init__(self, url: str, title: str = "ZapTune — универсальный автоподбор стратегий",
                 width: int = 1400, height: int = 900, can_hide=None, log_cb=None):
        self.url = url
        self.title = title
        self.width = width
        self.height = height
        self.can_hide = can_hide or (lambda: False)
        self.log_cb = log_cb or (lambda level, msg: None)
        self.window = None
        self.available = False
        self.error = ""
        self._closing = False

    def run(self, hidden: bool = False) -> bool:
        try:
            import webview
        except Exception as e:  # noqa: BLE001
            self.error = f"pywebview недоступен: {e}"
            return False
        try:
            self.window = webview.create_window(
                self.title, self.url, width=self.width, height=self.height,
                min_size=(1024, 680), hidden=bool(hidden), background_color="#070b12",
                text_select=True, confirm_close=False,
            )
            self.window.events.closing += self._on_closing
            self.available = True
            webview.start(gui="edgechromium", debug=False)
            return True
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"
            self.available = False
            return False
        finally:
            self.available = False
            self.window = None

    def _on_closing(self):
        """Клик по крестику окна: сворачиваем в трей, если трей доступен."""
        if self._closing:
            return True
        try:
            if self.can_hide():
                w = self.window
                if w is not None:
                    w.hide()
                return False  # отменяем закрытие окна
        except Exception:
            pass
        return True

    def show(self) -> bool:
        w = self.window
        if w is None:
            return False
        try:
            w.show()
            try:
                w.restore()
            except Exception:
                pass
            return True
        except Exception:
            return False

    def hide(self):
        try:
            if self.window is not None:
                self.window.hide()
        except Exception:
            pass

    def close(self):
        """Настоящее закрытие окна (при выходе из приложения)."""
        self._closing = True
        try:
            if self.window is not None:
                self.window.destroy()
        except Exception:
            pass
