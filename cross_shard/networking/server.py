import asyncio
import json
import websockets


class NetworkServer:
    def __init__(self, host, port, handler):
        self.host = host
        self.port = port
        self.handler = handler
        self._server = None

    async def _handle(self, ws):
        async for raw in ws:
            try:
                msg = json.loads(raw)
                resp = await self.handler(msg)
            except Exception as exc:  # keep the node alive on malformed input
                resp = {"msg_type": "ERROR", "ok": False, "error": str(exc)}
            if resp is not None:
                await ws.send(json.dumps(resp, separators=(",", ":")))

    async def start(self):
        self._server = await websockets.serve(self._handle, self.host, self.port, max_size=16 * 1024 * 1024)
        return self._server

    async def stop(self):
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def wait_forever(self):
        await asyncio.Future()
