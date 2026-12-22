"""Runbook indexing, BM25 + signal matching, and remediation action extraction."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .models import (
    IncidentCase,
    RemediationAction,
    RunbookMatch,
    TriageValidationError,
    VALID_RISK_LEVELS,
)

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_FENCED_ACTION_RE = re.compile(
    r"```remediation-action\s*\n(.*?)```",
    re.DOTALL | re.IGNORECASE,
)


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


@dataclass(frozen=True)
class RunbookSection:
    """Indexed section parsed from a Markdown operational runbook."""

    runbook_id: str
    title: str
    section: str
    source_path: str
    signals: tuple[str, ...]
    pipelines: tuple[str, ...]
    body: str
    remediation_actions: tuple[RemediationAction, ...]


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---\n"):
        return {}, text
    end_idx = text.find("\n---\n", 4)
    if end_idx == -1:
        return {}, text
    raw_header = text[4:end_idx]
    body = text[end_idx + 5 :]
    meta: dict[str, str] = {}
    for line in raw_header.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        meta[key.strip().lower()] = value.strip()
    return meta, body


def _parse_csv_list(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    cleaned = raw.strip().strip("[]")
    items = [item.strip().strip("\"'") for item in cleaned.split(",") if item.strip()]
    return tuple(items)


def _parse_actions(section_text: str, runbook_id: str) -> tuple[RemediationAction, ...]:
    actions: list[RemediationAction] = []
    for idx, match in enumerate(_FENCED_ACTION_RE.finditer(section_text), start=1):
        raw_block = match.group(1).strip()
        try:
            payload = json.loads(raw_block)
        except json.JSONDecodeError as exc:
            raise TriageValidationError(
                f"Invalid remediation-action JSON in runbook {runbook_id!r} block #{idx}: {exc}"
            ) from exc
        if not isinstance(payload, dict):
            raise TriageValidationError(
                f"Remediation action block #{idx} in {runbook_id!r} must be a JSON object."
            )

        action_id = str(payload.get("action_id", f"{runbook_id}-act-{idx}")).strip()
        title = str(payload.get("title", "")).strip()
        command = payload.get("command")
        risk_level = str(payload.get("risk_level", "read_only")).strip()
        requires_approval = bool(payload.get("requires_approval", risk_level == "high_impact"))
        verification_hint = str(payload.get("verification_hint", "")).strip()
        max_retries_raw = payload.get("max_retries", 0)
        backoff_raw = payload.get("retry_backoff_seconds", 0.0)
        verification_command = payload.get("verification_command")

        if not title:
            raise TriageValidationError(f"Remediation action {action_id!r} missing 'title'.")
        if not isinstance(command, list) or not command or not all(isinstance(tok, str) for tok in command):
            raise TriageValidationError(
                f"Remediation action {action_id!r} 'command' must be a non-empty list of strings."
            )
        if risk_level not in VALID_RISK_LEVELS:
            raise TriageValidationError(
                f"Remediation action {action_id!r} has invalid risk_level {risk_level!r}."
            )
        if isinstance(max_retries_raw, bool) or not isinstance(max_retries_raw, int) or not (0 <= max_retries_raw <= 5):
            raise TriageValidationError(
                f"Remediation action {action_id!r} 'max_retries' must be an integer between 0 and 5."
            )
        if isinstance(backoff_raw, bool) or not isinstance(backoff_raw, (int, float)) or not (0.0 <= float(backoff_raw) <= 30.0):
            raise TriageValidationError(
                f"Remediation action {action_id!r} 'retry_backoff_seconds' must be between 0.0 and 30.0."
            )
        if verification_command is not None and (
            not isinstance(verification_command, list)
            or not verification_command
            or not all(isinstance(tok, str) for tok in verification_command)
        ):
            raise TriageValidationError(
                f"Remediation action {action_id!r} 'verification_command' must be a non-empty list of strings."
            )

        actions.append(
            RemediationAction(
                action_id=action_id,
                title=title,
                command=list(command),
                risk_level=risk_level,
                requires_approval=requires_approval,
                verification_hint=verification_hint,
                max_retries=max_retries_raw,
                retry_backoff_seconds=float(backoff_raw),
                verification_command=list(verification_command) if verification_command is not None else None,
            )
        )
    return tuple(actions)


def load_runbooks(runbooks_dir: str | Path) -> list[RunbookSection]:
    """Load and parse all Markdown runbooks inside a directory."""
    root = Path(runbooks_dir)
    if not root.exists():
        raise TriageValidationError(f"Runbooks directory does not exist: {root}")
    if not root.is_dir():
        raise TriageValidationError(f"Runbooks path is not a directory: {root}")

    sections: list[RunbookSection] = []
    for md_path in sorted(root.rglob("*.md")):
        raw = md_path.read_text(encoding="utf-8")
        meta, body = _parse_frontmatter(raw)
        runbook_id = meta.get("runbook_id") or md_path.stem
        doc_title = meta.get("title") or md_path.stem.replace("_", " ").replace("-", " ").title()
        doc_signals = _parse_csv_list(meta.get("signals"))
        doc_pipelines = _parse_csv_list(meta.get("pipelines"))

        heading_splits = re.split(r"(?m)^(##\s+.+)$", body)
        if len(heading_splits) == 1:
            clean_body = _FENCED_ACTION_RE.sub("", body).strip()
            sections.append(
                RunbookSection(
                    runbook_id=runbook_id,
                    title=doc_title,
                    section="Overview",
                    source_path=md_path.relative_to(root).as_posix(),
                    signals=doc_signals,
                    pipelines=doc_pipelines,
                    body=clean_body,
                    remediation_actions=_parse_actions(body, runbook_id),
                )
            )
            continue

        preamble = heading_splits[0].strip()
        for idx in range(1, len(heading_splits), 2):
            heading_line = heading_splits[idx].lstrip("#").strip()
            section_content = heading_splits[idx + 1] if idx + 1 < len(heading_splits) else ""
            combined = f"{preamble}\n{section_content}".strip() if preamble else section_content.strip()
            clean_body = _FENCED_ACTION_RE.sub("", section_content).strip()
            sections.append(
                RunbookSection(
                    runbook_id=runbook_id,
                    title=doc_title,
                    section=heading_line,
                    source_path=md_path.relative_to(root).as_posix(),
                    signals=doc_signals,
                    pipelines=doc_pipelines,
                    body=clean_body,
                    remediation_actions=_parse_actions(combined if idx == 1 else section_content, runbook_id),
                )
            )

    return sections


class RunbookMatcher:
    """BM25 + explicit error-signal matcher ranking operational runbooks for an incident."""

    def __init__(self, sections: list[RunbookSection], *, k1: float = 1.5, b: float = 0.75) -> None:
        self.sections = list(sections)
        self.k1 = k1
        self.b = b
        self._doc_tokens: list[list[str]] = [
            _tokenize(
                f"{sec.title} {sec.section} {' '.join(sec.signals)} {' '.join(sec.pipelines)} {sec.body}"
            )
            for sec in self.sections
        ]
        self._doc_freqs: list[Counter[str]] = [Counter(tokens) for tokens in self._doc_tokens]
        self._avg_len = (
            sum(len(tokens) for tokens in self._doc_tokens) / len(self._doc_tokens)
            if self._doc_tokens
            else 1.0
        )
        df: Counter[str] = Counter()
        for counts in self._doc_freqs:
            for token in counts:
                df[token] += 1
        self._df = df

    def match(self, incident: IncidentCase, *, top_k: int = 3) -> list[RunbookMatch]:
        """Rank the top matching runbook sections for a given IncidentCase."""
        if top_k <= 0 or not self.sections:
            return []

        query_parts = [
            incident.pipeline,
            incident.title,
            *incident.error_codes,
            *incident.affected_stages,
            *incident.hypotheses,
            *(anom.metric_name for anom in incident.anomalies),
            *(anom.threshold_breached for anom in incident.anomalies),
        ]
        query_tokens = _tokenize(" ".join(query_parts))
        query_set = set(query_tokens)

        incident_signals_lower = {code.lower() for code in incident.error_codes} | {
            anom.metric_name.lower() for anom in incident.anomalies
        }

        n_docs = len(self.sections)
        scored: list[tuple[float, RunbookMatch]] = []

        for idx, sec in enumerate(self.sections):
            doc_len = max(len(self._doc_tokens[idx]), 1)
            counts = self._doc_freqs[idx]

            bm25 = 0.0
            for token in query_set:
                tf = counts.get(token, 0)
                if tf == 0:
                    continue
                df = self._df[token]
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                denom = tf + self.k1 * (1.0 - self.b + self.b * (doc_len / self._avg_len))
                bm25 += idf * ((tf * (self.k1 + 1.0)) / denom)

            matched_signals = [
                sig
                for sig in sec.signals
                if sig.lower() in incident_signals_lower or sig.lower() in " ".join(query_parts).lower()
            ]
            pipeline_bonus = 2.5 if incident.pipeline in sec.pipelines else 0.0
            signal_bonus = 3.0 * len(matched_signals)
            total_score = bm25 + signal_bonus + pipeline_bonus

            if total_score <= 0.0:
                continue

            summary_line = next(
                (line.strip() for line in sec.body.splitlines() if line.strip() and not line.strip().startswith("#")),
                sec.section,
            )
            scored.append(
                (
                    total_score,
                    RunbookMatch(
                        runbook_id=sec.runbook_id,
                        title=sec.title,
                        section=sec.section,
                        source_path=sec.source_path,
                        score=total_score,
                        matched_signals=tuple(sorted(set(matched_signals))),
                        summary=summary_line[:220],
                        remediation_actions=sec.remediation_actions,
                    ),
                )
            )

        scored.sort(key=lambda item: (-item[0], item[1].runbook_id, item[1].section))
        return [item[1] for item in scored[:top_k]]
