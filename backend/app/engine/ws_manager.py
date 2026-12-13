from collections import defaultdict
from typing import Any
from fastapi import WebSocket


class ConnectionManager:
    def __init__(self):
        self.active: dict[str, list[WebSocket]] = defaultdict(list)

    async def connect(self, investigation_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self.active[investigation_id].append(ws)

    def disconnect(self, investigation_id: str, ws: WebSocket) -> None:
        if ws in self.active.get(investigation_id, []):
            self.active[investigation_id].remove(ws)

    async def broadcast(self, investigation_id: str, event: dict[str, Any]) -> None:
        dead = []
        for ws in self.active.get(investigation_id, []):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(investigation_id, ws)


ws_manager = ConnectionManager()
