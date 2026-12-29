"""Writing report files of a stored scan, for the CLI and the web UI. Local data only."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sussus.engagement.models import LoadedEngagement
from sussus.plugins.api import PluginMeta
from sussus.report.diff import ScanSnapshot, diff_scans, diff_to_dict
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.model import Lang, ReportData, build_report
from sussus.store.db import EngagementStore

FORMATS = ("html", "json", "csv")


class ReportError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class WrittenReport:
    data: ReportData
    paths: tuple[Path, ...]


def write_private(path: Path, data: bytes) -> None:
    """Reports hold customer data: owner-only on POSIX, like the engagement store."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)


def json_report(data: ReportData) -> str:
    document = report_to_dict(data)
    if data.diff is not None:
        document["diff"] = diff_to_dict(data.diff, data.triage)
    return json.dumps(document, indent=2, ensure_ascii=False)


def report_stem(engagement_id: str, scan_id: str, lang: str) -> str:
    return f"{engagement_id}-{scan_id}-{lang}"


def write_reports(
    loaded: LoadedEngagement,
    store: EngagementStore,
    scan_id: str,
    *,
    lang: Lang,
    plugins: Mapping[str, PluginMeta],
    out_dir: Path,
    formats: Sequence[str] = FORMATS,
    baseline: str | None = None,
) -> WrittenReport:
    """Build the report of ``scan_id`` and write it in ``formats``. ``store`` stays open."""
    eng = loaded.engagement
    try:
        with store.snapshot():  # the two parts tell of the same state
            comparison = None
            if baseline is not None:
                old = ScanSnapshot.from_store(store, baseline)
                comparison = diff_scans(old, ScanSnapshot.from_store(store, scan_id))
            data = build_report(
                store,
                scan_id,
                lang=lang,
                plugins=plugins,
                now=datetime.now(UTC),
                engagement_file=loaded.raw,
                diff=comparison,
            )
    except (sqlite3.Error, ValueError) as exc:
        raise ReportError(f"cannot read scan data: {exc}") from exc
    stem = report_stem(eng.info.id, scan_id, lang)
    rendered = {
        "html": lambda: render_html(data).encode("utf-8"),
        "json": lambda: json_report(data).encode("utf-8"),
        "csv": lambda: to_csv(data).encode("utf-8-sig"),  # the BOM makes Excel read UTF-8
    }
    paths: list[Path] = []
    try:
        for fmt in formats:
            path = out_dir / f"{stem}.{fmt}"
            write_private(path, rendered[fmt]())
            paths.append(path)
    except OSError as exc:
        raise ReportError(f"cannot write report: {exc}") from exc
    return WrittenReport(data, tuple(paths))
