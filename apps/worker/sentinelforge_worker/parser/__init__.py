"""Document parsing: grounded entity and finding extraction from text-bearing raw documents."""

from .chunker import TextChunk, chunk_document, merge_extracted_records
from .deterministic import (
    ComboCredential,
    DeterministicExtractor,
    Indicator,
    classify_context,
    extract_deterministic,
    find_combo_credentials,
    find_indicators,
)
from .extractor import SYSTEM_PROMPT, DocumentParser, build_request
from .schemas import (
    PARSER_RESPONSE_SCHEMA,
    ExtractedFinding,
    ExtractionMode,
    ParseResult,
    finding_fingerprint,
    score_record,
)
from .span_verifier import (
    excerpt_sha256,
    is_document_id,
    normalize_entity_value,
    span_is_verified,
    verify_and_ground_span,
)
from .store import (
    InMemoryParserStore,
    ParserStore,
    PostgresParserStore,
    RawDocumentText,
    text_object_key,
)

__all__ = [
    "PARSER_RESPONSE_SCHEMA",
    "SYSTEM_PROMPT",
    "ComboCredential",
    "DeterministicExtractor",
    "DocumentParser",
    "ExtractedFinding",
    "ExtractionMode",
    "InMemoryParserStore",
    "Indicator",
    "ParseResult",
    "ParserStore",
    "PostgresParserStore",
    "RawDocumentText",
    "TextChunk",
    "build_request",
    "chunk_document",
    "classify_context",
    "excerpt_sha256",
    "extract_deterministic",
    "find_combo_credentials",
    "find_indicators",
    "finding_fingerprint",
    "is_document_id",
    "merge_extracted_records",
    "normalize_entity_value",
    "score_record",
    "span_is_verified",
    "text_object_key",
    "verify_and_ground_span",
]
