"""可选的离线 HTTP/JSON 办理服务（仅标准库）。

默认加载仓库 ``records/`` 合成资料，在内存中办理，不回写磁盘。目的是让网关、
执行团队回执或值班台在本地联调时有一个稳定端点；生产化的鉴权/持久化不在本
合成任务范围内。

用法::

    python3 server.py --host 127.0.0.1 --port 8765
    curl 'http://127.0.0.1:8765/api/analyze?scope=county-a'
    curl 'http://127.0.0.1:8765/api/trace/end-right'

写操作通过 ``POST /api/command``，body 为
``{"action": "record_receipt", "kwargs": {...}}``，仅允许白名单命令。
"""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from records_view import read_page
from service import DEFAULT_RECORDS, Actor, Service, trace_receipt

ALLOWED_COMMANDS = {
    "register_commission",
    "register_contract",
    "register_revocation",
    "revoke",
    "handover_commission",
    "record_observation",
    "add_observation",
    "issue_stop_order",
    "create_order",
    "propose_plan",
    "approve_plan",
    "record_receipt",
    "report_stop",
    "submit_execution",
    "assign",
}


def create_handler(service: Service) -> type[BaseHTTPRequestHandler]:
    lock = threading.RLock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "DispositionService/1.0"

        def log_message(self, *_args: Any) -> None:  # 保持测试输出干净
            return

        # -- 响应工具 ----------------------------------------------------- #
        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, error: Exception) -> None:
            self._send(status, {"ok": False, "error": type(error).__name__, "message": str(error)})

        def _actor_from_query(self, query: dict[str, list[str]]) -> Actor | None:
            scopes = query.get("scope") or query.get("county")
            contracts = query.get("contract")
            sites = query.get("site")
            name = (query.get("actor") or [None])[0]
            if not any([scopes, contracts, sites, name]):
                return None
            return Actor(name=name or "http-handler", scopes=scopes,
                         contracts=contracts, sites=sites)

        # -- GET ---------------------------------------------------------- #
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = parse_qs(parsed.query)
            try:
                if path == "/":
                    self._send(200, {
                        "service": "commission-revocation-disposition",
                        "endpoints": [
                            "/api/health", "/api/analyze", "/api/duty",
                            "/api/trace/<receipt_id>", "/api/sources/<name>",
                            "POST /api/command",
                        ],
                    })
                elif path == "/api/health":
                    self._send(200, {"ok": True})
                elif path == "/api/analyze":
                    as_of = (query.get("as_of") or query.get("now") or [None])[0]
                    actor = self._actor_from_query(query)
                    with lock:
                        self._send(200, service.analyze(now=as_of, actor=actor))
                elif path == "/api/duty":
                    with lock:
                        self._send(200, service.duty_board())
                elif path.startswith("/api/trace/"):
                    receipt_id = path.rsplit("/", 1)[-1]
                    with lock:
                        self._send(200, service.trace(receipt_id))
                elif path.startswith("/api/sources/"):
                    name = path.rsplit("/", 1)[-1]
                    offset = int((query.get("offset") or ["0"])[0])
                    limit = int((query.get("limit") or ["20"])[0])
                    with lock:
                        self._send(200, read_page(service.sources, name, offset, limit))
                else:
                    self._send(404, {"ok": False, "error": "not_found", "path": path})
            except KeyError as exc:
                self._error(404, exc)
            except (ValueError, TypeError) as exc:
                self._error(400, exc)
            except Exception as exc:  # pragma: no cover - 兜底，避免连接挂起
                self._error(500, exc)

        # -- POST --------------------------------------------------------- #
        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path.rstrip("/") != "/api/command":
                self._send(404, {"ok": False, "error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                body = json.loads(raw.decode("utf-8") or "{}")
                action = body.get("action")
                if action not in ALLOWED_COMMANDS:
                    self._send(403, {"ok": False, "error": "command_not_allowed",
                                     "allowed": sorted(ALLOWED_COMMANDS)})
                    return
                args = body.get("args", [])
                kwargs = body.get("kwargs", {})
                if not isinstance(args, list) or not isinstance(kwargs, dict):
                    raise ValueError("args 必须是数组，kwargs 必须是对象")
                with lock:
                    result = getattr(service, action)(*args, **kwargs)
                    self._send(200, {"ok": True, "action": action, "result": result,
                                    "audit_size": len(service.audit)})
            except json.JSONDecodeError as exc:
                self._error(400, exc)
            except Exception as exc:
                status = 404 if type(exc).__name__ == "NotFound" else 400
                self._send(status, {"ok": False, "error": type(exc).__name__, "message": str(exc)})

    return Handler


def serve(records: Path = DEFAULT_RECORDS, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    service = Service.load(records)
    httpd = ThreadingHTTPServer((host, port), create_handler(service))
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, default=DEFAULT_RECORDS)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    httpd = serve(args.records, args.host, args.port)
    print(f"disposition service on http://{args.host}:{httpd.server_address[1]}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
