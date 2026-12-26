"""WebSocket connection manager for real-time AgentShield dashboard updates."""

from __future__ import annotations

import json
from typing import Any, List

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, event_type: str, payload: Any) -> None:
        if not self.active:
            return
        message = json.dumps({"type": event_type, "payload": payload})
        dead: List[WebSocket] = []
        for ws in list(self.active):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)
