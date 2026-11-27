"""Request id, cache headers, access log and the ``/api/v1`` error envelope."""

from __future__ import annotations

import re
import time
import uuid
from contextvars import ContextVar
from http import HTTPStatus
from typing import Final

import structlog
from fastapi import FastAPI, Request
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .logging import get_logger

REQUEST_ID_HEADER: Final = "X-Request-ID"
API_PREFIX: Final = "/api/v1"
_VALID_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_NO_STORE_PREFIXES: Final = ("/health", "/api/")

request_id_var: ContextVar[str] = ContextVar("request_id", default="")
log = get_logger(__name__)


def resolve_request_id(candidate: str | None) -> str:
    if candidate and _VALID_REQUEST_ID.fullmatch(candidate):
        return candidate
    return str(uuid.uuid4())


def is_api_path(path: str) -> bool:
    return path == API_PREFIX or path.startswith(API_PREFIX + "/")


def error_envelope(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message, "request_id": request_id_var.get()}},
    )


def _code_for(status_code: int) -> str:
    if status_code == HTTPStatus.UNPROCESSABLE_ENTITY:
        return "validation_error"
    if status_code == HTTPStatus.INTERNAL_SERVER_ERROR:
        return "internal_error"
    try:
        phrase = HTTPStatus(status_code).phrase
    except ValueError:
        return f"http_{status_code}"
    return re.sub(r"[^a-z0-9]+", "_", phrase.lower()).strip("_")


class RequestContextMiddleware:
    """Outermost middleware, so its headers land on every response, errors and CORS
    preflights included. It also answers unhandled exceptions itself: Starlette's
    ``ServerErrorMiddleware`` sits outside all user middleware and would send a 500
    without the request id."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        incoming = next(
            (v.decode("latin-1") for k, v in scope.get("headers", []) if k == b"x-request-id"),
            None,
        )
        request_id = resolve_request_id(incoming)
        token = request_id_var.set(request_id)
        structlog.contextvars.bind_contextvars(request_id=request_id)
        started = time.perf_counter()
        status_code = 500
        response_started = False

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_code = message["status"]
                headers = MutableHeaders(scope=message)
                headers[REQUEST_ID_HEADER] = request_id
                if path.startswith(_NO_STORE_PREFIXES):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            log.error(
                "unhandled_exception",
                path=path,
                method=scope.get("method"),
                exc_type=type(exc).__name__,
            )
            if response_started:
                raise
            response: Response
            if is_api_path(path):
                response = error_envelope(500, "internal_error", "Internal server error")
            else:
                response = PlainTextResponse("Internal Server Error", status_code=500)
            await response(scope, receive, send_wrapper)
        finally:
            log.info(
                "http_request",
                method=scope.get("method"),
                path=path,
                status=status_code,
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )
            structlog.contextvars.unbind_contextvars("request_id")
            request_id_var.reset(token)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if not is_api_path(request.url.path):
            return await http_exception_handler(request, exc)
        message = exc.detail if isinstance(exc.detail, str) else HTTPStatus(exc.status_code).phrase
        response = error_envelope(exc.status_code, _code_for(exc.status_code), message)
        if exc.headers:
            response.headers.update(exc.headers)
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> Response:
        if not is_api_path(request.url.path):
            return await request_validation_exception_handler(request, exc)
        return error_envelope(422, "validation_error", "Request validation failed")
