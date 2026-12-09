import json
from pathlib import Path

from schemas import Finding, NormalizedFinding
from core.normalization import normalize_nuclei_findings
from core.dedup import dedupe
from reporting.cli_report import print_report
import io
from contextlib import redirect_stdout


FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "nuclei_sample.jsonl"


def test_normalize_nuclei_preserves_metadata():
    findings = []
    for line in FIXTURE.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = rec.get("info") or {}
        findings.append(Finding(
            source_tool="nuclei",
            template_id=rec.get("template-id"),
            severity=info.get("severity"),
            matched_at=rec.get("matched-at", ""),
            description=info.get("name"),
            metadata={
                "template_name": info.get("name"),
                "tags": info.get("tags") or [],
                "matcher_name": rec.get("matcher-name"),
                "extracted_results": rec.get("extracted-results") or [],
            },
        ))
    norm = normalize_nuclei_findings(findings, "http://127.0.0.1:8080", "s1")
    assert len(norm) == 4
    high = [n for n in norm if n.severity == "high"][0]
    assert high.metadata.get("template_id") == "cve-2021-1234"
    assert high.metadata.get("tags") == [] or isinstance(high.metadata.get("tags"), list)


def test_dedup_nuclei_preserves_provenance():
    a = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="high", metadata={"template_id": "t1"}, sources=["nuclei"])
    b = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="high", metadata={"template_id": "t1", "tags": ["cve"]}, sources=["nuclei"])
    out = dedupe([a, b])
    assert len(out) == 1
    assert "tags" in out[0].metadata


def test_dedup_distinct_templates():
    a = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1"}, sources=["nuclei"])
    b = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t2"}, sources=["nuclei"])
    out = dedupe([a, b])
    assert len(out) == 2


def test_dedup_distinct_matchers():
    a = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1", "matcher_name": "m1"}, sources=["nuclei"])
    b = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1", "matcher_name": "m2"}, sources=["nuclei"])
    out = dedupe([a, b])
    assert len(out) == 2


def test_dedup_distinct_extracted():
    a = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1", "extracted_results": ["a"]}, sources=["nuclei"])
    b = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1", "extracted_results": ["b"]}, sources=["nuclei"])
    out = dedupe([a, b])
    assert len(out) == 2


def test_dedup_identical_duplicates():
    a = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1", "matcher_name": "m1", "extracted_results": ["a"]}, sources=["nuclei"])
    b = NormalizedFinding(source_tool="nuclei", finding_type="vulnerability_signal", url="http://x", severity="info", metadata={"template_id": "t1", "matcher_name": "m1", "extracted_results": ["a"]}, sources=["nuclei"])
    out = dedupe([a, b])
    assert len(out) == 1


def test_cli_vulnerability_section_shows_info():
    from schemas import ScanReport, ScanStatus, ScanType, ScanMode
    from datetime import datetime, timezone
    findings = []
    for line in FIXTURE.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = rec.get("info") or {}
        findings.append(Finding(
            source_tool="nuclei",
            template_id=rec.get("template-id"),
            severity=info.get("severity"),
            matched_at=rec.get("matched-at", ""),
            description=info.get("name"),
        ))
    report = ScanReport(
        scan_id="s1",
        target="http://127.0.0.1:8080",
        scan_type=ScanType.WEB,
        mode=ScanMode.ACTIVE,
        status=ScanStatus.DONE,
        started_at=datetime.now(timezone.utc),
        findings=findings,
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        print_report(report)
    out = buf.getvalue()
    assert "INFORMATIONAL" in out or "Informational" in out
    assert "Example CVE" in out or "cve-2021-1234" in out

def test_dedup_missing_template_ids_uses_template_name():
    a = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_name": "Headers"}, sources=["nuclei"],
    )
    b = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_name": "Technology"}, sources=["nuclei"],
    )
    assert len(dedupe([a, b])) == 2


def test_dedup_missing_template_id_identical_merges():
    a = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_name": "Headers"}, sources=["nuclei"],
    )
    b = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_name": "Headers"}, sources=["nuclei"],
    )
    assert len(dedupe([a, b])) == 1


def test_dedup_informational_templates_remain_distinct():
    a = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_id": "headers"}, sources=["nuclei"],
    )
    b = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_id": "tech-detect"}, sources=["nuclei"],
    )
    out = dedupe([a, b])
    assert len(out) == 2
    assert all(item.severity == "info" for item in out)


def test_dedup_extracted_result_order_is_irrelevant():
    a = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_id": "t", "extracted_results": ["a", "b"]},
    )
    b = NormalizedFinding(
        source_tool="nuclei", finding_type="vulnerability_signal",
        url="http://x", severity="info",
        metadata={"template_id": "t", "extracted_results": ["b", "a"]},
    )
    assert len(dedupe([a, b])) == 1


def test_normalized_nuclei_is_marked_potential():
    finding = Finding(
        source_tool="nuclei",
        template_id="t1",
        severity="high",
        matched_at="http://x",
        verification_status="potential",
    )
    norm = normalize_nuclei_findings([finding], "http://x", "s1")
    assert norm[0].verification_status == "potential"


def test_cli_counts_match_normalized_nuclei_records():
    from schemas import ScanReport, ScanStatus, ScanType, ScanMode
    from datetime import datetime, timezone

    findings = []
    for line in FIXTURE.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = rec.get("info") or {}
        findings.append(Finding(
            source_tool="nuclei",
            template_id=rec.get("template-id"),
            severity=info.get("severity"),
            matched_at=rec.get("matched-at", ""),
            description=info.get("name"),
            verification_status="potential",
            metadata={
                "template_name": info.get("name"),
                "tags": info.get("tags") or [],
                "matcher_name": rec.get("matcher-name"),
                "extracted_results": rec.get("extracted-results") or [],
            },
        ))
    normalized = dedupe(
        normalize_nuclei_findings(findings, "http://127.0.0.1:8080", "s1")
    )
    report = ScanReport(
        scan_id="s1",
        target="http://127.0.0.1:8080",
        scan_type=ScanType.WEB,
        mode=ScanMode.ACTIVE,
        status=ScanStatus.DONE,
        started_at=datetime.now(timezone.utc),
        findings=findings,
        normalized_findings=normalized,
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        print_report(report)
    out = buf.getvalue()
    assert len(normalized) == 4
    assert "Potential signals   : 4" in out
    assert "Informational observations: 2" in out
    assert "High: 1" in out
    assert "Medium: 1" in out
    assert out.count("template=") >= 4
