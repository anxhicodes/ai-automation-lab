"""Correlation engine grouping pipeline logs and metric anomalies into incident cases."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import timedelta

from .models import (
    IncidentCase,
    LogEvent,
    MetricAnomaly,
    TimelineEvent,
    TriageValidationError,
)


_HYPOTHESIS_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("SCHEMA_DRIFT", "COLUMN_MISSING", "TYPE_MISMATCH", "SchemaError"),
        "Upstream source schema changed or omitted expected columns before transformation.",
    ),
    (
        ("DB_CONN_TIMEOUT", "POOL_EXHAUSTED", "CONNECTION_REFUSED", "TimeoutError", "latency"),
        "Downstream warehouse or database connection pool saturated under load or network stall.",
    ),
    (
        ("ROW_DROP", "EMPTY_BATCH", "BELOW_MIN", "zero_rows", "rows_loaded"),
        "Upstream extraction returned truncated or empty dataset, causing downstream volume drop.",
    ),
    (
        ("OOM_KILLED", "DISK_FULL", "MEMORY_LIMIT", "MemoryError"),
        "Worker container exceeded memory or ephemeral disk capacity during batch processing.",
    ),
    (
        ("DUPLICATE_KEY", "PK_VIOLATION", "IntegrityError", "CONFLICT"),
        "Non-idempotent replay or duplicate batch delivery triggered primary-key integrity conflict.",
    ),
    (
        ("RATE_LIMIT", "HTTP_429", "THROTTLED", "BACKOFF_EXHAUSTED"),
        "Upstream API rate limit exhausted retry budget during ingestion.",
    ),
    (
        ("STALE_WATERMARK", "LATE_DATA", "SLA_BREACH", "FRESHNESS"),
        "Upstream data delivery missed freshness SLA or stalled incremental watermark progression.",
    ),
)


def _derive_incident_id(pipeline: str, window_start_iso: str, index: int) -> str:
    digest = hashlib.sha256(f"{pipeline}:{window_start_iso}:{index}".encode("utf-8")).hexdigest()[:8]
    safe_pipe = "".join(ch if ch.isalnum() else "-" for ch in pipeline.lower()).strip("-")
    return f"INC-{safe_pipe[:18]}-{digest}"


def _classify_severity(
    error_count: int,
    critical_count: int,
    warning_count: int,
    anomalies: list[MetricAnomaly],
) -> str:
    anomaly_points = sum(anomaly.severity_score for anomaly in anomalies)
    score = critical_count * 5 + error_count * 2 + warning_count + anomaly_points
    if critical_count >= 1 or score >= 12:
        return "SEV1"
    if error_count >= 2 or score >= 7:
        return "SEV2"
    if error_count >= 1 or anomalies:
        return "SEV3"
    return "SEV4"


def _infer_hypotheses(
    logs: list[LogEvent],
    anomalies: list[MetricAnomaly],
) -> tuple[str, ...]:
    corpus = " ".join(
        [
            *(f"{log.event_code} {log.error_type or ''} {log.message}" for log in logs),
            *(f"{anom.metric_name} {anom.threshold_breached} {anom.summary}" for anom in anomalies),
        ]
    ).lower()

    matched: list[str] = []
    for keywords, hypothesis in _HYPOTHESIS_RULES:
        if any(keyword.lower() in corpus for keyword in keywords):
            matched.append(hypothesis)

    if not matched:
        matched.append(
            "Pipeline execution encountered correlated operational errors and metric drift; inspect timeline signals."
        )
    return tuple(matched)


def _build_title(pipeline: str, logs: list[LogEvent], anomalies: list[MetricAnomaly]) -> str:
    error_codes = sorted({log.event_code for log in logs if log.is_signal})
    if error_codes:
        primary = error_codes[0]
        if anomalies:
            return f"{pipeline}: {primary} with {anomalies[0].metric_name} anomaly"
        return f"{pipeline}: {primary} incident burst"
    if anomalies:
        return f"{pipeline}: {anomalies[0].metric_name} anomaly"
    return f"{pipeline}: operational warning burst"


def correlate_incidents(
    logs: list[LogEvent],
    anomalies: list[MetricAnomaly],
    *,
    window_minutes: int = 15,
) -> list[IncidentCase]:
    """Group error/warning log events and metric anomalies into time-windowed IncidentCases."""
    if window_minutes <= 0:
        raise TriageValidationError("window_minutes must be greater than zero.")

    window_delta = timedelta(minutes=window_minutes)

    by_pipeline_logs: dict[str, list[LogEvent]] = defaultdict(list)
    for event in logs:
        if event.is_signal:
            by_pipeline_logs[event.pipeline].append(event)

    by_pipeline_anomalies: dict[str, list[MetricAnomaly]] = defaultdict(list)
    for anomaly in anomalies:
        by_pipeline_anomalies[anomaly.pipeline].append(anomaly)

    pipelines = sorted(set(by_pipeline_logs.keys()) | set(by_pipeline_anomalies.keys()))
    incidents: list[IncidentCase] = []

    for pipeline in pipelines:
        signals: list[tuple[object, str, LogEvent | MetricAnomaly]] = []
        for event in by_pipeline_logs.get(pipeline, []):
            signals.append((event.timestamp, "log", event))
        for anomaly in by_pipeline_anomalies.get(pipeline, []):
            signals.append((anomaly.timestamp, "anomaly", anomaly))

        signals.sort(key=lambda item: item[0])  # type: ignore[arg-type]
        if not signals:
            continue

        clusters: list[list[tuple[object, str, LogEvent | MetricAnomaly]]] = []
        current_cluster: list[tuple[object, str, LogEvent | MetricAnomaly]] = [signals[0]]
        last_ts = signals[0][0]

        for entry in signals[1:]:
            ts = entry[0]
            if ts - last_ts <= window_delta:  # type: ignore[operator]
                current_cluster.append(entry)
            else:
                clusters.append(current_cluster)
                current_cluster = [entry]
            last_ts = ts
        clusters.append(current_cluster)

        for idx, cluster in enumerate(clusters, start=1):
            cluster_logs = [item[2] for item in cluster if item[1] == "log"]
            cluster_anomalies = [item[2] for item in cluster if item[1] == "anomaly"]

            typed_logs = [item for item in cluster_logs if isinstance(item, LogEvent)]
            typed_anomalies = [item for item in cluster_anomalies if isinstance(item, MetricAnomaly)]

            timestamps = [item[0] for item in cluster]
            window_start = min(timestamps)  # type: ignore[type-var]
            window_end = max(timestamps)  # type: ignore[type-var]

            error_count = sum(1 for log in typed_logs if log.level == "ERROR")
            critical_count = sum(1 for log in typed_logs if log.level == "CRITICAL")
            warning_count = sum(1 for log in typed_logs if log.level == "WARNING")
            severity = _classify_severity(error_count, critical_count, warning_count, typed_anomalies)

            timeline: list[TimelineEvent] = []
            for log in typed_logs:
                timeline.append(
                    TimelineEvent(
                        timestamp=log.timestamp,
                        source=f"log:{log.service}",
                        kind=f"{log.level}:{log.event_code}",
                        summary=log.message,
                        details={
                            "run_id": log.run_id,
                            "stage": log.stage,
                            "error_type": log.error_type,
                        },
                    )
                )
            for anomaly in typed_anomalies:
                timeline.append(
                    TimelineEvent(
                        timestamp=anomaly.timestamp,
                        source=f"metric:{anomaly.metric_name}",
                        kind="METRIC_ANOMALY",
                        summary=anomaly.summary,
                        details={
                            "value": anomaly.value,
                            "baseline": anomaly.baseline,
                            "deviation_pct": anomaly.deviation_pct,
                            "z_score": anomaly.z_score,
                        },
                    )
                )
            timeline.sort(key=lambda item: (item.timestamp, item.source, item.kind))

            incident_id = _derive_incident_id(pipeline, window_start.isoformat(), idx)  # type: ignore[attr-defined]
            incidents.append(
                IncidentCase(
                    incident_id=incident_id,
                    pipeline=pipeline,
                    severity=severity,
                    title=_build_title(pipeline, typed_logs, typed_anomalies),
                    window_start=window_start,  # type: ignore[arg-type]
                    window_end=window_end,  # type: ignore[arg-type]
                    affected_services=tuple(sorted({log.service for log in typed_logs})),
                    affected_stages=tuple(sorted({log.stage for log in typed_logs if log.stage})),
                    run_ids=tuple(sorted({log.run_id for log in typed_logs if log.run_id})),
                    error_codes=tuple(sorted({log.event_code for log in typed_logs})),
                    log_error_count=error_count + critical_count,
                    log_warning_count=warning_count,
                    anomalies=tuple(typed_anomalies),
                    hypotheses=_infer_hypotheses(typed_logs, typed_anomalies),
                    timeline=tuple(timeline),
                )
            )

    severity_rank = {"SEV1": 0, "SEV2": 1, "SEV3": 2, "SEV4": 3}
    incidents.sort(key=lambda inc: (severity_rank.get(inc.severity, 9), inc.window_start, inc.incident_id))
    return incidents
