import asyncio
import json
import websockets


async def websocket_send(host: str, port: int, message: dict, timeout: float = 2.0) -> dict:
    uri = f"ws://{host}:{port}"
    async with websockets.connect(uri, open_timeout=timeout, close_timeout=timeout, max_size=16 * 1024 * 1024) as ws:
        await ws.send(json.dumps(message, separators=(",", ":")))
        try:
            raw = await asyncio.wait_for(ws.recv(), timeout=timeout)
            return json.loads(raw)
        except asyncio.TimeoutError:
            return {"ok": True, "timeout_waiting_response": True}


async def websocket_send_many(targets: list[tuple[str, int]], message: dict, timeout: float = 2.0) -> list[dict]:
    async def one(target):
        host, port = target
        try:
            resp = await websocket_send(host, port, message, timeout=timeout)
            resp.setdefault("target", {"host": host, "port": port})
            return resp
        except Exception as exc:
            return {"ok": False, "target": {"host": host, "port": port}, "error": str(exc)}

    return await asyncio.gather(*(one(t) for t in targets))
