from __future__ import annotations

from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.discard(websocket)

    @property
    def client_count(self) -> int:
        return len(self.active_connections)

    async def broadcast_json(self, message: dict[str, Any]) -> None:
        stale_connections: list[WebSocket] = []
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                stale_connections.append(connection)

        for connection in stale_connections:
            self.disconnect(connection)


manager = ConnectionManager()


def register_websocket(app: FastAPI) -> None:
    @app.websocket("/ws/telemetry")
    async def telemetry_socket(websocket: WebSocket) -> None:
        await manager.connect(websocket)
        orchestrator = websocket.app.state.orchestrator
        await websocket.send_json({"type": "status", "payload": orchestrator.get_status()})
        if orchestrator.last_event:
            await websocket.send_json({"type": "telemetry", "payload": orchestrator.last_event})

        try:
            while True:
                message = await websocket.receive_text()
                if message == "ping":
                    await websocket.send_json({"type": "pong"})
                elif message == "snapshot" and orchestrator.last_event:
                    await websocket.send_json({"type": "telemetry", "payload": orchestrator.last_event})
                else:
                    await websocket.send_json({"type": "status", "payload": orchestrator.get_status()})
        except WebSocketDisconnect:
            manager.disconnect(websocket)
