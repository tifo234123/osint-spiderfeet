"""Extraction records, the LLM response schema, and the deterministic risk scorer.

An ``ExtractedFinding`` already satisfies every ``findings`` CHECK it can be held to
before persistence: title and summary are redacted and sized, the entity value is
normalized, every span names a canonical document id, and the breakdown is non-empty.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sentinelforge_shared.schemas import EntityType, EvidenceSpan, FindingType, Severity

from ..crawler.dedup import redact_secrets
from ..scout.query_proposer import LLMRunAudit
from .span_verifier import is_document_id, normalize_entity_value

TITLE_MAX_CHARS: Final = 512
SUMMARY_MAX_CHARS: Final = 16_384
DATA_CLASS_MAX_CHARS: Final = 128
MAX_DATA_CLASSES: Final = 20
MAX_RECORDS_PER_RESPONSE: Final = 50
MAX_QUOTES_PER_RECORD: Final = 5
QUOTE_MAX_CHARS: Final = 2000
MAX_SPANS_PER_FINDING: Final = 25
SCORER_VERSION: Final = "parser-v1"

ExtractionMode = Literal["llm", "deterministic_fallback", "hybrid"]
RecordMode = Literal["llm", "deterministic"]

EXTRACTED_FINDING_TYPES: Final = (
    FindingType.DARKWEB_MENTION,
    FindingType.PASTE_LEAK,
    FindingType.STEALER_LOG,
)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")

PARSER_RESPONSE_SCHEMA: Final[dict[str, Any]] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["records"],
    "properties": {
        "records": {
            "type": "array",
            "minItems": 0,
            "maxItems": MAX_RECORDS_PER_RESPONSE,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "finding_type",
                    "title",
                    "summary",
                    "entity_type",
                    "entity_value",
                    "data_classes",
                    "confidence",
                    "evidence_quotes",
                ],
                "properties": {
                    "finding_type": {"enum": [t.value for t in EXTRACTED_FINDING_TYPES]},
                    "title": {"type": "string", "minLength": 1, "maxLength": TITLE_MAX_CHARS},
                    "summary": {"type": "string", "minLength": 1, "maxLength": SUMMARY_MAX_CHARS},
                    "entity_type": {"enum": [t.value for t in EntityType]},
                    "entity_value": {"type": "string", "minLength": 1, "maxLength": 1024},
                    "data_classes": {
                        "type": "array",
                        "maxItems": MAX_DATA_CLASSES,
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": DATA_CLASS_MAX_CHARS,
                        },
                    },
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "evidence_quotes": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_QUOTES_PER_RECORD,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["quote"],
                            "properties": {
                                "quote": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": QUOTE_MAX_CHARS,
                                },
                                "start_char": {"type": "integer", "minimum": 0},
                                "end_char": {"type": "integer", "minimum": 1},
                            },
                        },
                    },
                },
            },
        }
    },
}


def clean_text(value: str, limit: int) -> str:
    """Redacted, control-free, trimmed to ``limit``; may come back empty."""
    text = _CONTROL.sub(" ", redact_secrets(value)).strip()
    return text[:limit].rstrip()


def clean_data_classes(values: Iterable[str]) -> list[str]:
    """What ``sf_jsonb_is_string_set(..., '^\\S(.{0,126}\\S)?$')`` would accept, deduplicated."""
    classes: dict[str, str] = {}
    for raw in values:
        item = " ".join(str(raw).split())[:DATA_CLASS_MAX_CHARS].strip()
        if item:
            classes.setdefault(item.casefold(), item)
    return list(classes.values())[:MAX_DATA_CLASSES]


def finding_fingerprint(
    finding_type: FindingType, entity_type: EntityType, entity_value: str, document_id: str
) -> str:
    key = f"{finding_type.value}|{entity_type.value}:{entity_value}|{document_id}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class ExtractedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_type: FindingType
    title: str = Field(min_length=1, max_length=TITLE_MAX_CHARS)
    summary: str = Field(min_length=1, max_length=SUMMARY_MAX_CHARS)
    entity_type: EntityType
    entity_value: str = Field(min_length=1, max_length=1024)
    data_classes: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_breakdown: dict[str, Any] = Field(min_length=1)
    evidence_spans: list[EvidenceSpan] = Field(min_length=1, max_length=MAX_SPANS_PER_FINDING)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("finding_type")
    @classmethod
    def _check_finding_type(cls, value: FindingType) -> FindingType:
        if value not in EXTRACTED_FINDING_TYPES:
            raise ValueError("a parsed finding cannot be a breach_exposure")
        return value

    @field_validator("title", "summary", mode="before")
    @classmethod
    def _redact(cls, value: Any) -> Any:
        if isinstance(value, str):
            return _CONTROL.sub(" ", redact_secrets(value)).strip()
        return value

    @field_validator("data_classes")
    @classmethod
    def _check_data_classes(cls, value: list[str]) -> list[str]:
        return clean_data_classes(value)

    @model_validator(mode="after")
    def _check_record(self) -> Self:
        if normalize_entity_value(self.entity_type, self.entity_value) != self.entity_value:
            raise ValueError("entity_value is not a normalized value of its entity_type")
        documents = {span.document_id for span in self.evidence_spans}
        if len(documents) != 1 or not is_document_id(next(iter(documents))):
            raise ValueError("evidence_spans must cite one canonical document id")
        expected = finding_fingerprint(
            self.finding_type, self.entity_type, self.entity_value, next(iter(documents))
        )
        if self.fingerprint != expected:
            raise ValueError("fingerprint does not match the finding's identity")
        return self

    @property
    def document_id(self) -> str:
        return self.evidence_spans[0].document_id

    @property
    def merge_key(self) -> tuple[FindingType, EntityType, str]:
        return (self.finding_type, self.entity_type, self.entity_value)


@dataclass(frozen=True, slots=True)
class ParseResult:
    document_id: str
    extraction_mode: ExtractionMode
    chunks_processed: int
    chunks_truncated: bool
    findings: list[ExtractedFinding] = field(default_factory=list)
    llm_runs: list[LLMRunAudit] = field(default_factory=list)
    dropped_unverified_records: int = 0


# ---------------------------------------------------------------- risk scoring

_FINDING_TYPE_BASE: Final[dict[FindingType, float]] = {
    FindingType.STEALER_LOG: 70.0,
    FindingType.PASTE_LEAK: 55.0,
    FindingType.DARKWEB_MENTION: 35.0,
}
_DATA_CLASS_WEIGHTS: Final[tuple[tuple[str, float], ...]] = (
    ("password hash", 10.0),
    ("password", 20.0),
    ("credit card", 20.0),
    ("cookie", 12.0),
    ("session", 12.0),
    ("token", 12.0),
    ("hash", 6.0),
    ("phone", 4.0),
    ("email", 4.0),
    ("ip address", 3.0),
)
_MAX_DATA_CLASS_WEIGHT: Final = 25.0
_SEVERITY_FLOORS: Final = (
    (85.0, Severity.CRITICAL),
    (65.0, Severity.HIGH),
    (40.0, Severity.MEDIUM),
    (20.0, Severity.LOW),
)


def data_class_weight(data_classes: Iterable[str]) -> float:
    total = 0.0
    for item in data_classes:
        folded = item.casefold()
        total += next((w for marker, w in _DATA_CLASS_WEIGHTS if marker in folded), 1.0)
    return min(_MAX_DATA_CLASS_WEIGHT, total)


def severity_for(risk_score: float) -> Severity:
    return next((s for floor, s in _SEVERITY_FLOORS if risk_score >= floor), Severity.INFO)


def score_record(
    finding_type: FindingType,
    data_classes: Iterable[str],
    confidence: float,
    mode: RecordMode,
) -> tuple[Severity, float, dict[str, Any]]:
    """Severity, ``risk_score`` in [0, 100] and a breakdown that is never empty."""
    base = _FINDING_TYPE_BASE[finding_type]
    weight = data_class_weight(data_classes)
    bounded = min(1.0, max(0.0, confidence))
    score = round(min(100.0, (base + weight) * (0.5 + 0.5 * bounded)), 2)
    breakdown: dict[str, Any] = {
        "scorer_version": SCORER_VERSION,
        "extraction_mode": mode,
        "confidence": round(bounded, 4),
        "finding_type_base": base,
        "data_class_weight": weight,
    }
    return severity_for(score), score, breakdown


def build_finding(
    *,
    document_id: str,
    finding_type: FindingType,
    title: str,
    summary: str,
    entity_type: EntityType,
    entity_value: str,
    data_classes: Iterable[str],
    confidence: float,
    spans: Iterable[EvidenceSpan],
    mode: RecordMode,
) -> ExtractedFinding:
    classes = clean_data_classes(data_classes)
    severity, risk, breakdown = score_record(finding_type, classes, confidence, mode)
    return ExtractedFinding(
        finding_type=finding_type,
        title=title,
        summary=summary,
        entity_type=entity_type,
        entity_value=entity_value,
        data_classes=classes,
        confidence=confidence,
        severity=severity,
        risk_score=risk,
        risk_breakdown=breakdown,
        evidence_spans=sort_spans(spans)[:MAX_SPANS_PER_FINDING],
        fingerprint=finding_fingerprint(finding_type, entity_type, entity_value, document_id),
    )


def sort_spans(spans: Iterable[EvidenceSpan]) -> list[EvidenceSpan]:
    unique: dict[tuple[str, int, int], EvidenceSpan] = {}
    for span in spans:
        unique.setdefault((span.document_id, span.start_char, span.end_char), span)
    return [unique[k] for k in sorted(unique, key=lambda k: (k[1], k[2]))]


def breakdown_mode(breakdown: Mapping[str, Any]) -> str:
    return str(breakdown.get("extraction_mode", ""))


__all__ = [
    "EXTRACTED_FINDING_TYPES",
    "MAX_SPANS_PER_FINDING",
    "PARSER_RESPONSE_SCHEMA",
    "SCORER_VERSION",
    "ExtractedFinding",
    "ExtractionMode",
    "ParseResult",
    "RecordMode",
    "breakdown_mode",
    "build_finding",
    "clean_data_classes",
    "clean_text",
    "data_class_weight",
    "finding_fingerprint",
    "score_record",
    "severity_for",
]
