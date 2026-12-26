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
