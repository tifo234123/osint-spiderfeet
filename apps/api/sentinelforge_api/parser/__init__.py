"""AI Parser & Entity Extraction API surface."""

from __future__ import annotations

from .router import router
from .schemas import (
    ExtractedFindingListResponse,
    ExtractedFindingResponse,
    ParseDocumentRequest,
    ParserRunListResponse,
    ParserRunResponse,
    ParseTriggerResponse,
    RawDocumentDetailResponse,
    RawDocumentListResponse,
    RawDocumentSummary,
)
from .service import (
    DISPATCH_TIMEOUT_SECONDS,
    PARSE_TASK_NAME,
    TEXT_EXCERPT_PREVIEW_CHARS,
    CeleryParserTaskDispatcher,
    DocumentNotFoundError,
    DocumentNotParseableError,
    ParserDatabaseUnavailableError,
    ParserError,
    ParserService,
    ParserTaskDispatcher,
)

__all__ = [
    "DISPATCH_TIMEOUT_SECONDS",
    "PARSE_TASK_NAME",
    "TEXT_EXCERPT_PREVIEW_CHARS",
    "CeleryParserTaskDispatcher",
    "DocumentNotFoundError",
    "DocumentNotParseableError",
    "ExtractedFindingListResponse",
    "ExtractedFindingResponse",
    "ParseDocumentRequest",
    "ParseTriggerResponse",
    "ParserDatabaseUnavailableError",
    "ParserError",
    "ParserRunListResponse",
    "ParserRunResponse",
    "ParserService",
    "ParserTaskDispatcher",
    "RawDocumentDetailResponse",
    "RawDocumentListResponse",
    "RawDocumentSummary",
    "router",
]
