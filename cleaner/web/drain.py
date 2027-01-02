"""Приватный сокет установщика: приём закрыт, пока установщик держит соединение."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path

from cleaner.native import rust
from cleaner.queueing import Budget


class AgentExecutor(ThreadPoolExecutor):
    """Считает также закрытие потоков агента после разрыва HTTP-соединения."""

    def __init__(self, max_workers: int):
        super().__init__(max_workers=max_workers, thread_name_prefix="cleaner-agent")
        self._work = rust.PendingWork()

    def submit(self, fn, /, *args, **kwargs):
        return self._work.submit(super().submit, fn, args, kwargs)

    def on_done(self, future, callback):
        """Keep drain busy until the follow-up close has been scheduled, even if the read finishes first."""
        self._work.on_done(future, callback)

    def pending(self) -> int:
        return self._work.count()


class UpdateDrain:
    def __init__(self, budget: Budget, agents: AgentExecutor, socket_path: str):
        self.budget = budget
        self.agents = agents
        self.path = Path(socket_path) if socket_path else None
        self.gate = rust.UpdateGate()

    @asynccontextmanager
    async def listen(self):
        if self.path is None:
            yield
            return
        # Родительский каталог создаёт systemd с правами 0700. При запуске нового
        # экземпляра старый разъём мог остаться после аварийной остановки.
        self.path.unlink(missing_ok=True)
        server = await asyncio.start_unix_server(self._serve, path=self.path)
        try:
            yield
        finally:
            server.close()
            if self.gate.installer is not None:
                self.gate.installer.close()
            await server.wait_closed()
            self.path.unlink(missing_ok=True)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            while True:
                report, accepted, timeout = self.gate.drain_report(writer, self.budget, self.agents)
                writer.write(report)
                await writer.drain()
                if not accepted:
                    return
                try:
                    if not await asyncio.wait_for(reader.read(1), timeout=timeout):
                        return
                except TimeoutError:
                    continue
        except OSError:
            pass
        finally:
            self.gate.disconnect(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
