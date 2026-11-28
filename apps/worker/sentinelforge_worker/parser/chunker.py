"""Overlapping chunks of a document, and the merge that undoes the overlap.

Chunk offsets are global code-point offsets, so ``text[c.start_char:c.end_char] == c.text``
and a span grounded in a chunk is already a span of the document.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from .schemas import (
    MAX_SPANS_PER_FINDING,
    ExtractedFinding,
    breakdown_mode,
    finding_fingerprint,
    sort_spans,
)

# A cut is moved back to a line or word break only within the last fifth of a chunk,
# so a document without breaks still advances by at least 80% of a chunk per step.
BOUNDARY_WINDOW_RATIO: Final = 0.2


@dataclass(frozen=True, slots=True)
class TextChunk:
    index: int
    start_char: int
    end_char: int
    text: str


def chunk_document(
    text: str, *, max_chars: int = 12_000, overlap_chars: int = 500, max_chunks: int = 32
) -> tuple[list[TextChunk], bool]:
    """``(chunks, truncated)``; ``truncated`` is True when text past the last chunk is dropped."""
    if max_chars < 1:
        raise ValueError("max_chars must be >= 1")
    if not 0 <= overlap_chars < max_chars:
        raise ValueError("overlap_chars must be >= 0 and less than max_chars")
    if max_chunks < 1:
        raise ValueError("max_chunks must be >= 1")
    length = len(text)
    chunks: list[TextChunk] = []
    start = 0
    while start < length:
        if len(chunks) == max_chunks:
            return chunks, True
        end = min(length, start + max_chars)
        if end < length:
            end = _break_before(text, start, end, max_chars)
        chunks.append(TextChunk(len(chunks), start, end, text[start:end]))
        if end >= length:
            break
        start = _next_start(text, start, end, overlap_chars)
    return chunks, False


def _break_before(text: str, start: int, end: int, max_chars: int) -> int:
    floor = max(start + 1, end - int(max_chars * BOUNDARY_WINDOW_RATIO))
    newline = text.rfind("\n", floor, end)
    if newline >= 0:
        return newline + 1
    for position in range(end - 1, floor - 1, -1):
        if text[position].isspace():
            return position + 1
    return end


def _next_start(text: str, start: int, end: int, overlap_chars: int) -> int:
    """Steps back by the overlap, then forward to a word start, so no chunk opens mid-token."""
    candidate = max(start + 1, end - overlap_chars)
    if text[candidate - 1].isspace():
        return candidate
    for position in range(candidate, end):
        if text[position].isspace():
            return position + 1
    return candidate


def merge_extracted_records(records: Sequence[ExtractedFinding]) -> list[ExtractedFinding]:
    """One record per ``(finding_type, entity_type, entity_value)``, in first-seen order.

    Spans are unioned and sorted, data classes unioned, and confidence and risk take the
    maximum; severity and breakdown follow the record that set the maximum risk."""
    merged: dict[tuple[str, str, str], ExtractedFinding] = {}
    for record in records:
        key = (record.finding_type.value, record.entity_type.value, record.entity_value)
        current = merged.get(key)
        if current is None:
            merged[key] = record
            continue
        riskiest = record if record.risk_score > current.risk_score else current
        modes = {breakdown_mode(current.risk_breakdown), breakdown_mode(record.risk_breakdown)}
        breakdown = dict(riskiest.risk_breakdown)
        if len(modes) > 1:
            breakdown["extraction_mode"] = "hybrid"
        spans = sort_spans([*current.evidence_spans, *record.evidence_spans])
        merged[key] = ExtractedFinding(
            finding_type=current.finding_type,
            title=current.title,
            summary=current.summary,
            entity_type=current.entity_type,
            entity_value=current.entity_value,
            data_classes=[*current.data_classes, *record.data_classes],
            confidence=max(current.confidence, record.confidence),
            severity=riskiest.severity,
            risk_score=max(current.risk_score, record.risk_score),
            risk_breakdown=breakdown,
            evidence_spans=spans[:MAX_SPANS_PER_FINDING],
            fingerprint=finding_fingerprint(
                current.finding_type,
                current.entity_type,
                current.entity_value,
                spans[0].document_id,
            ),
        )
    return list(merged.values())


__all__ = ["BOUNDARY_WINDOW_RATIO", "TextChunk", "chunk_document", "merge_extracted_records"]
