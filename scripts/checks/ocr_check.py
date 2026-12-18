"""Проверка начала этапа 2: качество и скорость ocr-ru на сканах владельца (раздел 19 спецификации).

  CLEANER_GATEWAY_KEY=… python scripts/checks/ocr_check.py http://10.20.0.10:30000 <каталог для результата> <файлы PNG/JPEG>…
Ключ берётся из окружения и никуда не выводится. Результат — markdown по странице рядом с именем файла.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from http.client import HTTPException
from pathlib import Path


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def ocr(gateway: str, key: str, image: bytes) -> dict:
    body = json.dumps({"model": "ocr-ru", "image": base64.b64encode(image).decode("ascii")}).encode("utf-8")
    error: int | str = 503
    for attempt in range(10):
        delay = 10
        request = urllib.request.Request(
            f"{gateway.rstrip('/')}/pages/ocr", data=body, method="POST",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open(request, timeout=1300) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code != 503:
                return {"error": exc.code, "body": exc.read().decode("utf-8", "replace")[:200]}
            error = 503
            retry_after = exc.headers.get("Retry-After") or ""
            delay = max(1, min(60, int(retry_after) if retry_after.isdigit() else 10))  # или дата HTTP — тогда 10 с
        except (urllib.error.URLError, OSError, HTTPException):
            error = "network"
        if attempt < 9:
            time.sleep(delay)
    return {"error": error}


def main() -> None:
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    gateway, out, files = sys.argv[1], Path(sys.argv[2]), [Path(p) for p in sys.argv[3:]]
    key = os.environ.get("CLEANER_GATEWAY_KEY")
    if not key:
        sys.exit("CLEANER_GATEWAY_KEY не задан")
    out.mkdir(parents=True, exist_ok=True)
    for path in files:
        started = time.perf_counter()
        answer = ocr(gateway, key, path.read_bytes())
        seconds = time.perf_counter() - started
        if "markdown" in answer:
            (out / f"{path.stem}.md").write_text(answer["markdown"], encoding="utf-8")
            print(f"D: {path.name}: {seconds:.0f} с, знаков {answer.get('chars')}, "
                  f"покрытие {answer.get('coverage_ratio')}, латинизированных слов {answer.get('homoglyph_words')}")
        else:
            print(f"D: {path.name}: отказ {answer.get('error')}")


if __name__ == "__main__":
    main()
