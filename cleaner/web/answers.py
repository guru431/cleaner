"""Асинхронная доставка событий браузеру и Studio. Чтение базы и восстановление идут в рабочем потоке."""
import asyncio
from time import monotonic

from fastapi import Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse

from cleaner.native import rust


def answer_stream(request: Request, chat: str, item: str, wait: float, tick: float, restorer, restore=None):
    state = request.app.state
    stream = rust.AnswerSubscription(state, chat, item, monotonic(), wait, restorer, restore)

    async def events():
        while not await request.is_disconnected():
            frames, finished = await run_in_threadpool(stream.poll, state, monotonic)
            for frame in frames:
                yield frame
            if finished:
                return
            await asyncio.sleep(tick)

    headers = {"X-Accel-Buffering": "no"}
    if restore is not None:
        headers["Cache-Control"] = "no-store"
    return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
