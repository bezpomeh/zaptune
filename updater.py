# -*- coding: utf-8 -*-
"""ZapTune: проверка обновлений на GitHub.

Репозиторий задаётся константой GITHUB_REPO (или переменной окружения
ZAPTUNE_GITHUB_REPO). После публикации проекта на GitHub укажите здесь
владельца и имя репозитория, например "username/zaptune".
Проверка не требует API GitHub: берётся редирект страницы /releases/latest.
"""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.parse
import urllib.request

GITHUB_REPO = os.environ.get("ZAPTUNE_GITHUB_REPO", "bezpomeh/zaptune").strip().strip("/")
UPDATE_ASSET = "ZapTuneSetup.exe"


def _parse_version(v: str) -> tuple:
    """'v1.2.3' -> (1, 2, 3); нечисловые суффиксы отбрасываются при сравнении."""
    nums = re.findall(r"\d+", str(v or ""))
    out = [int(x) for x in nums[:4]]
    while len(out) < 4:
        out.append(0)
    return tuple(out)


def check_updates(current: str, repo: str | None = None, timeout: float = 10.0) -> dict:
    repo = (repo or GITHUB_REPO or "").strip().strip("/")
    res = {"ok": False, "current": current, "latest": "", "available": False,
           "url": "", "repo": repo, "message": ""}
    if not repo or "/" not in repo:
        res["message"] = "Не указан GitHub-репозиторий (updater.py: GITHUB_REPO)"
        return res
    url = f"https://github.com/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": f"ZapTune/{current}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            final = r.geturl()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res["message"] = (f"Релизы не найдены: github.com/{repo} ещё не опубликован "
                              f"или не имеет ни одного релиза")
        else:
            res["message"] = f"GitHub ответил HTTP {e.code}"
        return res
    except Exception as e:  # noqa: BLE001
        res["message"] = f"Нет связи с GitHub: {type(e).__name__}: {str(e)[:140]}"
        return res
    m = re.search(r"/releases/tag/([^/?#]+)", final)
    if not m:
        res["message"] = "Не удалось определить версию последнего релиза на GitHub"
        return res
    latest = urllib.parse.unquote(m.group(1)).strip()
    res["latest"] = latest
    res["url"] = final.split("?")[0]
    res["ok"] = True
    if _parse_version(latest) > _parse_version(current):
        res["available"] = True
        res["message"] = f"Доступно обновление: {latest} (установлена {current})"
    else:
        res["message"] = f"Установлена последняя версия {current} (на GitHub: {latest})"
    return res


def installer_url(repo: str | None = None, tag: str | None = None) -> str:
    repo = (repo or GITHUB_REPO or "").strip().strip("/")
    if tag:
        return f"https://github.com/{repo}/releases/download/{tag}/{UPDATE_ASSET}"
    return f"https://github.com/{repo}/releases/latest/download/{UPDATE_ASSET}"


def download_installer(repo: str | None = None, dest=None, progress_cb=None, tag: str | None = None,
                       timeout: float = 180.0) -> tuple:
    """Скачивает установщик ZapTuneSetup.exe из релиза GitHub для самообновления.

    progress_cb(done_bytes, total_bytes) вызывается по мере загрузки.
    Возвращает (ok, error).
    """
    import pathlib
    if dest is None:
        return False, "не указан путь для сохранения"
    dest = pathlib.Path(dest)
    url = installer_url(repo, tag)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "ZapTune-Updater",
                                                   "Accept": "application/octet-stream"})
        with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
            try:
                total = int(r.headers.get("Content-Length") or 0)
            except Exception:
                total = 0
            done = 0
            if progress_cb:
                try:
                    progress_cb(0, total)
                except Exception:
                    pass
            while True:
                chunk = r.read(262144)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                if progress_cb:
                    try:
                        progress_cb(done, total)
                    except Exception:
                        pass
    except urllib.error.HTTPError as e:
        return False, f"Не удалось скачать обновление: GitHub ответил HTTP {e.code}"
    except Exception as e:  # noqa: BLE001
        return False, f"Не удалось скачать обновление: {type(e).__name__}: {str(e)[:140]}"
    try:
        size = dest.stat().st_size
    except Exception:
        size = 0
    if total and size != total:
        return False, f"Загрузка прервана: скачано {size} из {total} байт"
    if size < 20 * 1024 * 1024:
        return False, "Скачанный файл слишком маленький — похоже, релиз ещё не содержит установщик"
    try:
        with open(dest, "rb") as f:
            head = f.read(2)
        if head != b"MZ":
            return False, "Скачанный файл не является исполняемым файлом Windows"
    except Exception as e:  # noqa: BLE001
        return False, f"Не удалось проверить скачанный файл: {e}"
    return True, ""
