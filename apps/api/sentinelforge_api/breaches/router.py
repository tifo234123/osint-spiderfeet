"""``/api/v1/breaches`` and ``/api/v1/corpus`` endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request
from sentinelforge_shared.schemas import (
    BreachListResponse,
    BreachLookupRequest,
    BreachLookupResponse,
    BreachSourceProvider,
    CorpusImportRequest,
    CorpusImportResponse,
    PwnedPasswordRequest,
    PwnedPasswordResponse,
)

from ..logging import get_logger
from ..middleware import request_id_var
from .providers import ProviderUnavailableError
from .service import BreachLookupService, DatabaseUnavailableError

log = get_logger(__name__)

router = APIRouter(tags=["breaches"])


def _service(request: Request) -> BreachLookupService:
    service: BreachLookupService | None = getattr(request.app.state, "breach_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="breach lookup is not available")
    return service


@router.post("/api/v1/breaches/lookup", response_model=BreachLookupResponse)
async def lookup_breaches(body: BreachLookupRequest, request: Request) -> BreachLookupResponse:
    service = _service(request)
    try:
        return await service.lookup(body, request_id=request_id_var.get() or None)
    except ValueError as exc:
        # The reason names the rule, never echoes the query.
        raise HTTPException(
            status_code=422, detail="query must be an email address or a domain name"
        ) from exc


@router.get("/api/v1/breaches", response_model=BreachListResponse)
async def list_breaches(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    provider: BreachSourceProvider | None = None,
    query: Annotated[str | None, Query(max_length=320)] = None,
) -> BreachListResponse:
    service = _service(request)
    try:
        return await service.list_breaches(
            limit=limit, offset=offset, provider=provider, query=query
        )
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post("/api/v1/breaches/pwned-password", response_model=PwnedPasswordResponse)
async def pwned_password(body: PwnedPasswordRequest, request: Request) -> PwnedPasswordResponse:
    service = _service(request)
    try:
        return await service.check_password(
            sha1_prefix=body.sha1_prefix, sha1_suffix=body.sha1_suffix, password=body.password
        )
    except ProviderUnavailableError as exc:
        status_code = {"timeout": 504, "rate_limited": 429}.get(exc.status, 502)
        raise HTTPException(status_code=status_code, detail=exc.detail) from exc


@router.get("/api/v1/breaches/pwned-password/range/{sha1_prefix}")
async def pwned_password_range(sha1_prefix: str, request: Request) -> dict[str, Any]:
    """True end-to-end k-anonymity range endpoint: receives ONLY the 5-char SHA-1 prefix."""
    service = _service(request)
    try:
        return await service.fetch_password_range(sha1_prefix)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ProviderUnavailableError as exc:
        status_code = {"timeout": 504, "rate_limited": 429}.get(exc.status, 502)
        raise HTTPException(status_code=status_code, detail=exc.detail) from exc


@router.post("/api/v1/corpus/import", response_model=CorpusImportResponse)
async def import_corpus(body: CorpusImportRequest, request: Request) -> CorpusImportResponse:
    # Imported lazily: the importer is optional at boot and pulls in the LLM router.
    from . import corpus_importer

    service = _service(request)
    settings = service.settings
    hmac_key = settings.password_hmac_key
    try:
        if service.session_factory is None or body.dry_run:
            summary = await _drain(corpus_importer, body, settings, hmac_key, request, session=None)
        else:
            async with service.session_factory() as session, session.begin():
                summary = await _drain(
                    corpus_importer,
                    body,
                    settings,
                    hmac_key,
                    request,
                    session=session,
                    tenant_id=service.tenant_id,
                )
    except corpus_importer.CorpusPathError as exc:
        raise HTTPException(
            status_code=400, detail="file_path is outside the allowed roots"
        ) from exc
    except corpus_importer.CorpusImporterError as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:200]) from exc
    except OSError as exc:
        raise HTTPException(status_code=400, detail="file could not be read") from exc
    return CorpusImportResponse(
        source_name=body.source_name,
        detected_format=str(getattr(summary, "format", body.format_hint)),
        rows_processed=int(getattr(summary, "rows_seen", 0)),
        entities_upserted=int(
            getattr(summary, "entities_upserted", getattr(summary, "rows_imported", 0))
        ),
        breach_accounts_upserted=int(
            getattr(summary, "breach_accounts_upserted", getattr(summary, "rows_imported", 0))
        ),
        findings_created=int(getattr(summary, "findings_created", 0)),
        llm_assisted=bool(getattr(summary, "llm_assisted", False)),
        dry_run=body.dry_run,
    )


async def _drain(
    corpus_importer: Any,
    body: CorpusImportRequest,
    settings: Any,
    hmac_key: Any,
    request: Request,
    *,
    session: Any,
    tenant_id: Any = None,
) -> Any:
    router_llm = (
        getattr(request.app.state, "llm_router", None) if body.use_llm_column_inference else None
    )
    batches, summary = await corpus_importer.import_corpus_stream(
        body.file_path,
        allowed_roots=settings.corpus_import_allowed_root_list,
        fmt=body.format_hint,
        hmac_key=hmac_key.get_secret_value() if hmac_key is not None else None,
        dry_run=body.dry_run,
        session=session,
        tenant_id=tenant_id,
        source_name=body.source_name,
        llm_router=router_llm,
        settings=settings,
    )
    async for _batch in batches:
        pass
    return summary


__all__ = ["router"]
