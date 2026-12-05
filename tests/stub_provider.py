"""Заглушка облачного провайдера на петле (AC-3.2…AC-3.6, AC-4.3, AC-5.1): запоминает запросы и отвечает событиями
протокола, по которому её спросили; без "stream": true — обычным ответом OpenAI-совместимого шлюза.

script — ответы шлюзу агентов (планы 5Б, 5В) на POST /v1/messages, …/chat/completions и …/responses по шагам,
очередной шаг на каждый запрос: список событий (Anthropic и Responses — строками «event: …» / «data: …»; Chat
Completions — строками «data: …» и «data: [DONE]») или словарь — {"status": 429, "body": {…}, "headers": {…}} (ответ
ошибкой), {"message": {…}} (ответ без потока), {"events": […], "cut": True} (Chat Completions без «[DONE]»).
Событие {"pause": <секунды>} в списке — пауза перед следующим событием, само не пишется (модель думает посреди ответа);
вместо секунд — threading.Event: пауза до его установки.
Шаг-функция может и ждать (threading.Event): заглушка получила запрос, а заголовков ответа ещё нет.
count_tokens — 404, как у провайдера без этого маршрута."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class StubProvider:
    def __init__(self, script: list | None = None, *, keep_history: bool = True) -> None:
        self.keep_history = keep_history
        self.requests: list[dict] = []          # path, headers, body
        self.pieces: list[str] = ["Ответ"]
        self.script: list = list(script or [])
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        # shutdown() ждёт конца опроса. Короткий интервал уменьшает стоимость каждой тестовой заглушки.
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.lock = threading.Lock()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> StubProvider:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    def bodies(self) -> str:
        return json.dumps([request["body"] for request in self.requests], ensure_ascii=False)

    def headers(self, number: int = -1) -> dict[str, str]:
        """Заголовки запроса number — в нижнем регистре."""
        return {name.lower(): value for name, value in self.requests[number]["headers"].items()}

    def _events(self, path: str, body: dict) -> tuple[list[dict], str] | None:
        if path.endswith("/chat/completions"):
            return [{"choices": [{"delta": {"content": piece}}]} for piece in self.pieces], "data: [DONE]\n\n"
        if path.endswith("/v1/messages"):
            events = [{"type": "message_start", "message": {}}]
            events += [{"type": "content_block_delta", "delta": {"type": "text_delta", "text": p}} for p in self.pieces]
            return events + [{"type": "message_stop"}], ""
        if path.endswith("/responses"):
            events = [{"type": "response.created", "response": {"id": "resp_stub", "output": []}}]
            events += [{"type": "response.output_text.delta", "item_id": "msg_stub", "output_index": 0, "content_index": 0,
                        "delta": p} for p in self.pieces]
            return events + [{"type": "response.completed", "response": {"id": "resp_stub", "status": "completed"}}], ""
        return None

    def _step(self, body: dict) -> dict:
        """Шаг — и функция тела запроса: ответ модели с заменами, которые выдал шлюз."""
        with self.lock:
            step = self.script.pop(0)
        step = step(body) if callable(step) else step
        return {"events": step} if isinstance(step, list) else step

    def _handler(stub) -> type[BaseHTTPRequestHandler]:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _json(self, status: int, payload: object, headers: dict | None = None) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
                recorded = {"path": self.path, "headers": dict(self.headers), "body": body}
                if stub.keep_history:
                    stub.requests.append(recorded)
                else:
                    stub.requests[:] = [recorded]
                route = self.path.split("?")[0]
                if route.endswith("/count_tokens"):
                    self._json(404, {"type": "error", "error": {"type": "not_found_error", "message": "Not found"}})
                    return
                if stub.script and route.endswith(("/v1/messages", "/chat/completions", "/responses")):
                    self._scripted(stub._step(body), route)
                    return
                if not body.get("stream"):
                    self._json(200, {"choices": [{"message": {"content": "".join(stub.pieces)}, "finish_reason": "stop"}]})
                    return
                found = stub._events(route, body)
                if found is None:
                    self.send_error(404)
                    return
                events, tail = found
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.end_headers()
                for event in events:
                    self.wfile.write(f"data: {json.dumps(event, ensure_ascii=False)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                self.wfile.write(tail.encode("utf-8"))

            def _scripted(self, step: dict, route: str) -> None:
                if "status" in step:
                    self._json(step["status"], step.get("body", {}), step.get("headers"))
                    return
                if "message" in step:
                    self._json(200, step["message"])
                    return
                chat = route.endswith("/chat/completions")
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("x-request-id" if chat else "request-id", "req_stub")
                self.end_headers()
                for event in step["events"]:
                    if "pause" in event:
                        pause = event["pause"]
                        pause.wait() if isinstance(pause, threading.Event) else time.sleep(pause)
                        continue
                    data = f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
                    self.wfile.write((data if chat else f"event: {event['type']}\n{data}").encode("utf-8"))
                    self.wfile.flush()
                if chat and not step.get("cut"):
                    self.wfile.write(b"data: [DONE]\n\n")

        return Handler
