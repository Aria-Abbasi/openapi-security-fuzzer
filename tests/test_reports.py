"""HTML and Markdown report rendering, escaping and empty states."""

from __future__ import annotations

from pathlib import Path

from openapi_security_fuzzer.http import HttpExchange, HttpRequest, HttpResponse
from openapi_security_fuzzer.reporters import (
    ReportContext,
    render_html,
    render_markdown,
    write_html,
    write_markdown,
)


def report_context(finding_factory) -> ReportContext:
    evidence = HttpExchange(
        identity="bob",
        request=HttpRequest(
            method="GET",
            url="http://target/items/1",
            headers={"Authorization": "Bearer super-secret-token"},
            body=None,
        ),
        response=HttpResponse(
            status=200,
            headers={"content-type": "application/json"},
            text='{"id": 1, "name": "<script>alert(1)</script>"}',
            elapsed_ms=3.0,
        ),
    ).to_dict()
    finding = finding_factory(
        description='Identity bob received <script>alert("x")</script> data.',
        evidence=[evidence],
    )
    return ReportContext(
        campaign_id="campaign-9",
        campaign_name="report <test>",
        target_url="http://target",
        spec_name="openapi.json",
        findings=[finding],
        stats={"requests": 10, "coverage_percent": 80.0, "by_severity": {"critical": 1}},
        started_at="2024-09-24T03:12:00+00:00",
        finished_at="2024-09-24T03:12:02+00:00",
        endpoints=[
            {
                "execution_index": 0,
                "method": "POST",
                "path": "/items",
                "mutation_count": 5,
                "request_count": 3,
                "auth_required": True,
                "probed": True,
            }
        ],
    )


def test_html_report_escapes_untrusted_content(finding_factory) -> None:
    output = render_html(report_context(finding_factory))
    assert "<!DOCTYPE html>" in output
    assert "sev-critical" in output
    assert "coverage" in output
    assert "&lt;script&gt;" in output
    assert "<script>alert" not in output
    assert "super-secret-token" not in output
    assert "[redacted]" in output
    assert "/items" in output
    assert "POST" in output


def test_html_report_uses_an_empty_state_without_findings(finding_factory) -> None:
    empty = ReportContext(
        campaign_id="empty",
        campaign_name="empty campaign",
        target_url="http://target",
        spec_name="openapi.json",
        findings=[],
        stats={},
        endpoints=[],
    )
    output = render_html(empty)
    assert "No findings were confirmed" in output
    assert "No operations were discovered" in output
    assert "empty campaign" in output


def test_markdown_report_contains_summary_and_escaped_findings(finding_factory) -> None:
    output = render_markdown(report_context(finding_factory))
    assert "# report &lt;test&gt;" in output
    assert "| Severity | Findings |" in output
    assert "| critical | 1 |" in output
    assert "### 1." in output
    assert "&lt;script&gt;" in output
    assert "<script>alert" not in output
    assert "super-secret-token" not in output


def test_report_writers_create_directories(tmp_path: Path, finding_factory) -> None:
    context = report_context(finding_factory)
    html_path = write_html(context, tmp_path / "nested" / "report.html")
    markdown_path = write_markdown(context, tmp_path / "nested" / "summary.md")
    assert html_path.is_file() and html_path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert markdown_path.is_file() and "Severity summary" in markdown_path.read_text(encoding="utf-8")
