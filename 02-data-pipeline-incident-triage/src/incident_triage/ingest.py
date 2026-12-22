"""Ingestion and anomaly detection for structured pipeline logs and metrics."""

from __future__ import annotations

import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from .models import (
    LogEvent,
    MetricAnomaly,
    MetricPoint,
    TriageValidationError,
    VALID_LOG_LEVELS,
    parse_utc_timestamp,
)


def _optional_float(value: Any, field_name: str) -> float | None:
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise TriageValidationError(f"Invalid numeric value for {field_name}: {value!r}") from exc
    if not math.isfinite(parsed):
        raise TriageValidationError(f"Non-finite numeric value for {field_name}: {value!r}")
    return parsed


def _optional_int(value: Any, field_name: str) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise TriageValidationError(f"Invalid integer value for {field_name}: {value!r}") from exc


def load_log_events(path: str | Path) -> list[LogEvent]:
    """Load structured pipeline logs from a JSONL or JSON array file."""
    file_path = Path(path)
    if not file_path.exists():
        raise TriageValidationError(f"Log file does not exist: {file_path}")

    raw_text = file_path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []

    records: list[dict[str, Any]] = []
    if raw_text.startswith("["):
        try:
            loaded = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise TriageValidationError(f"Malformed JSON log array in {file_path}: {exc}") from exc
        if not isinstance(loaded, list):
            raise TriageValidationError(f"Expected JSON array in {file_path}.")
        for idx, item in enumerate(loaded, start=1):
            if not isinstance(item, dict):
                raise TriageValidationError(f"Log entry #{idx} in {file_path} must be an object.")
            records.append(item)
    else:
        for line_no, line in enumerate(raw_text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise TriageValidationError(
                    f"Malformed JSONL at {file_path}:{line_no}: {exc}"
                ) from exc
            if not isinstance(item, dict):
                raise TriageValidationError(f"Log line {line_no} in {file_path} must be an object.")
            records.append(item)

    events: list[LogEvent] = []
    for idx, record in enumerate(records, start=1):
        timestamp = parse_utc_timestamp(str(record.get("timestamp", "")))
        pipeline = str(record.get("pipeline", "")).strip()
        service = str(record.get("service", "")).strip() or "pipeline-runner"
        level = str(record.get("level", "INFO")).strip().upper()
        event_code = str(record.get("event_code", "GENERIC_EVENT")).strip() or "GENERIC_EVENT"
        message = str(record.get("message", "")).strip()

        if not pipeline:
            raise TriageValidationError(f"Log entry #{idx} missing required 'pipeline' field.")
        if level not in VALID_LOG_LEVELS:
            raise TriageValidationError(
                f"Log entry #{idx} has unsupported level {level!r}; expected one of {VALID_LOG_LEVELS}."
            )
        if not message:
            raise TriageValidationError(f"Log entry #{idx} missing required 'message' field.")

        metadata = record.get("metadata")
        if metadata is None:
            metadata_dict: dict[str, Any] = {}
        elif isinstance(metadata, dict):
            metadata_dict = dict(metadata)
        else:
            raise TriageValidationError(f"Log entry #{idx} 'metadata' must be a JSON object.")

        events.append(
            LogEvent(
                timestamp=timestamp,
                pipeline=pipeline,
                service=service,
                level=level,
                event_code=event_code,
                message=message,
                run_id=str(record["run_id"]).strip() if record.get("run_id") else None,
                stage=str(record["stage"]).strip() if record.get("stage") else None,
                duration_ms=_optional_float(record.get("duration_ms"), "duration_ms"),
                row_count=_optional_int(record.get("row_count"), "row_count"),
                error_type=str(record["error_type"]).strip() if record.get("error_type") else None,
                metadata=metadata_dict,
            )
        )

    events.sort(key=lambda item: (item.timestamp, item.pipeline, item.event_code))
    return events


def load_metric_points(path: str | Path) -> list[MetricPoint]:
    """Load time-series pipeline metrics from a CSV or JSON file."""
    file_path = Path(path)
    if not file_path.exists():
        raise TriageValidationError(f"Metrics file does not exist: {file_path}")

    suffix = file_path.suffix.lower()
    rows: list[dict[str, Any]] = []
    if suffix == ".json":
        try:
            loaded = json.loads(file_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise TriageValidationError(f"Malformed JSON metrics in {file_path}: {exc}") from exc
        if not isinstance(loaded, list):
            raise TriageValidationError(f"Metrics JSON in {file_path} must be an array.")
        for idx, item in enumerate(loaded, start=1):
            if not isinstance(item, dict):
                raise TriageValidationError(f"Metric entry #{idx} must be an object.")
            rows.append(item)
    else:
        with file_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                return []
            for row in reader:
                rows.append(dict(row))

    points: list[MetricPoint] = []
    for idx, row in enumerate(rows, start=1):
        timestamp = parse_utc_timestamp(str(row.get("timestamp", "")))
        pipeline = str(row.get("pipeline", "")).strip()
        metric_name = str(row.get("metric_name", "")).strip()
        value = _optional_float(row.get("value"), "value")
        if not pipeline or not metric_name or value is None:
            raise TriageValidationError(
                f"Metric row #{idx} requires non-empty 'pipeline', 'metric_name', and numeric 'value'."
            )
        threshold_max = _optional_float(row.get("threshold_max"), "threshold_max")
        threshold_min = _optional_float(row.get("threshold_min"), "threshold_min")
        if threshold_min is not None and threshold_max is not None and threshold_min > threshold_max:
            raise TriageValidationError(
                f"Metric row #{idx} has threshold_min ({threshold_min}) > threshold_max ({threshold_max})."
            )
        points.append(
            MetricPoint(
                timestamp=timestamp,
                pipeline=pipeline,
                metric_name=metric_name,
                value=value,
                unit=str(row.get("unit", "") or "").strip(),
                baseline=_optional_float(row.get("baseline"), "baseline"),
                threshold_max=threshold_max,
                threshold_min=threshold_min,
            )
        )

    points.sort(key=lambda item: (item.timestamp, item.pipeline, item.metric_name))
    return points


def detect_metric_anomalies(
    points: list[MetricPoint],
    *,
    z_threshold: float = 2.5,
    drift_pct_threshold: float = 40.0,
) -> list[MetricAnomaly]:
    """Detect deterministic threshold breaches and statistical drift in pipeline metrics."""
    if z_threshold <= 0:
        raise TriageValidationError("z_threshold must be positive.")
    if drift_pct_threshold <= 0:
        raise TriageValidationError("drift_pct_threshold must be positive.")

    grouped: dict[tuple[str, str], list[MetricPoint]] = defaultdict(list)
    for point in points:
        grouped[(point.pipeline, point.metric_name)].append(point)

    anomalies: list[MetricAnomaly] = []
    for (pipeline, metric_name), series in grouped.items():
        values = [point.value for point in series]
        mean = sum(values) / len(values)
        variance = sum((val - mean) ** 2 for val in values) / len(values)
        std_dev = math.sqrt(variance)

        for point in series:
            reasons: list[str] = []
            severity_score = 0
            z_score: float | None = None
            deviation_pct: float | None = None

            if std_dev > 1e-9 and len(series) >= 4:
                z_score = round((point.value - mean) / std_dev, 3)

            reference = point.baseline if point.baseline is not None else mean
            if reference is not None and abs(reference) > 1e-9:
                deviation_pct = round(((point.value - reference) / abs(reference)) * 100.0, 2)

            if point.threshold_max is not None and point.value > point.threshold_max:
                reasons.append(f"above_max({point.value} > {point.threshold_max})")
                severity_score += 3
            if point.threshold_min is not None and point.value < point.threshold_min:
                reasons.append(f"below_min({point.value} < {point.threshold_min})")
                severity_score += 3
            if z_score is not None and abs(z_score) >= z_threshold:
                reasons.append(f"z_score({z_score})")
                severity_score += 2
            if deviation_pct is not None and abs(deviation_pct) >= drift_pct_threshold:
                reasons.append(f"baseline_drift({deviation_pct:+.1f}%)")
                severity_score += 2

            if reasons:
                unit_suffix = f" {point.unit}" if point.unit else ""
                summary = (
                    f"{metric_name}={point.value}{unit_suffix} on {pipeline} "
                    f"triggered {', '.join(reasons)}"
                )
                anomalies.append(
                    MetricAnomaly(
                        timestamp=point.timestamp,
                        pipeline=pipeline,
                        metric_name=metric_name,
                        value=point.value,
                        baseline=point.baseline,
                        threshold_breached=", ".join(reasons),
                        deviation_pct=deviation_pct,
                        z_score=z_score,
                        severity_score=severity_score,
                        summary=summary,
                    )
                )

    anomalies.sort(key=lambda item: (item.timestamp, item.pipeline, item.metric_name))
    return anomalies
