#!/usr/bin/env bash
# Изменено для лабораторной 07: проверка входных отчётов и общий набор находок.
set -euo pipefail

LAB07_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB07_OUT="${LAB07_ROOT}/sca/unified-reports"

python3 - "${LAB07_ROOT}" "${LAB07_OUT}" <<'PYTHON_EOF'
import csv
import html
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

root, out_dir = map(Path, sys.argv[1:])
inputs = {
    "semgrep": "sast/semgrep-report.json",
    "checkov": "sast/checkov-report.json",
    "dependency_check": "sca/dependency-check-report/dependency-check-report.json",
    "dependency_check_maven": "sca/maven-dependency-check-report/dependency-check-report.json",
}


def load_report(relative_path):
    path = root / relative_path
    try:
        with path.open(encoding="utf-8") as stream:
            report = json.load(stream)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Нельзя прочитать {path}: {error}") from error
    if not isinstance(report, dict):
        raise SystemExit(f"Ожидался JSON-объект: {path}")
    return report


reports = {name: load_report(path) for name, path in inputs.items()}
semgrep = reports["semgrep"]
checkov = reports["checkov"]
if semgrep.get("errors") or not semgrep.get("paths", {}).get("scanned"):
    raise SystemExit("Semgrep: есть ошибки или отсутствуют просканированные файлы")
if checkov.get("results", {}).get("parsing_errors") or checkov.get("summary", {}).get("parsing_errors"):
    raise SystemExit("Checkov: есть ошибки разбора")
if not checkov.get("summary", {}).get("resource_count"):
    raise SystemExit("Checkov: нет проверенных ресурсов")
for name in ("dependency_check", "dependency_check_maven"):
    report = reports[name]
    if not report.get("dependencies") or report.get("scanInfo", {}).get("analysisExceptions"):
        raise SystemExit(f"{name}: нет зависимостей или есть ошибки анализа")

fields = ["Tool", "ID", "Severity", "Component", "Version", "File", "Line", "CVSS", "Description"]
rows = []


def add_finding(tool, identifier, severity, component, version, location, line, score, description):
    rows.append(dict(zip(fields, [
        tool, identifier, severity or "UNKNOWN", component, version,
        location, line, score, description,
    ])))


def cvss_score(vulnerability):
    for field, key in (("cvssv4", "baseScore"), ("cvssv3", "baseScore"), ("cvssv2", "score")):
        value = (vulnerability.get(field) or {}).get(key)
        if value is not None:
            return value
    return ""


for finding in semgrep.get("results", []):
    extra = finding.get("extra", {})
    location = finding.get("path", "")
    add_finding("Semgrep", finding.get("check_id", ""), extra.get("severity"),
                Path(location).name, "", location, finding.get("start", {}).get("line", ""),
                "", extra.get("message", ""))

for finding in checkov.get("results", {}).get("failed_checks", []):
    location = finding.get("file_path", "")
    lines = finding.get("file_line_range") or []
    add_finding("Checkov", finding.get("check_id", ""), finding.get("severity"),
                Path(location).name, "", location, lines[0] if lines else "",
                "", finding.get("check_name", ""))

for name, tool in (("dependency_check", "Dependency-Check CLI"),
                   ("dependency_check_maven", "Dependency-Check Maven")):
    for dependency in reports[name].get("dependencies", []):
        packages = dependency.get("packages") or []
        package_id = packages[0].get("id", "") if packages else ""
        version = unquote(package_id.rsplit("@", 1)[1].split("?", 1)[0]) if "@" in package_id else ""
        for vulnerability in dependency.get("vulnerabilities", []):
            add_finding(tool, vulnerability.get("name", ""), vulnerability.get("severity"),
                        dependency.get("fileName", ""), version, dependency.get("filePath", ""),
                        "", cvss_score(vulnerability), vulnerability.get("description", ""))

sca_rows = [row for row in rows if row["Tool"].startswith("Dependency-Check")]
counts = Counter(row["Tool"] for row in rows)
summary = {
    "findings_by_tool": {tool: counts[tool] for tool in (
        "Semgrep", "Checkov", "Dependency-Check CLI", "Dependency-Check Maven"
    )},
    "finding_records": len(rows),
    "sca_records": len(sca_rows),
    "sca_unique_cves": len({row["ID"] for row in sca_rows if row["ID"].startswith("CVE-")}),
}
unified = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "summary": summary,
    "semgrep": {"findings_count": len(semgrep.get("results", [])), **semgrep},
    "checkov": {
        "passed": checkov.get("summary", {}).get("passed", 0),
        "failed": checkov.get("summary", {}).get("failed", 0),
        "failed_checks": checkov.get("results", {}).get("failed_checks", []),
        **checkov,
    },
    "findings": rows,
}
for name in ("dependency_check", "dependency_check_maven"):
    unified[name] = {"dependencies_count": len(reports[name]["dependencies"]), **reports[name]}

out_dir.mkdir(parents=True, exist_ok=True)
with (out_dir / "unified-report.json").open("w", encoding="utf-8") as stream:
    json.dump(unified, stream, ensure_ascii=False, indent=2)


def csv_cell(value):
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


with (out_dir / "unified-report.csv").open("w", encoding="utf-8", newline="") as stream:
    writer = csv.writer(stream)
    writer.writerow(fields)
    writer.writerows([[csv_cell(row[field]) for field in fields] for row in rows])

table_head = "".join(f"<th>{html.escape(field)}</th>" for field in fields)
table_body = "\n".join(
    "<tr>" + "".join(f"<td>{html.escape(str(row[field]))}</td>" for field in fields) + "</tr>"
    for row in rows
)
document = (
    '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
    '<title>Единый отчёт безопасности</title>'
    '<style>body{font-family:sans-serif;margin:24px}table{border-collapse:collapse}'
    'th,td{border:1px solid #ccc;padding:8px;text-align:left;vertical-align:top}'
    'th{background:#eee}td{overflow-wrap:anywhere}</style></head><body>'
    '<h1>Единый отчёт безопасности</h1>'
    '<p>Находки сканеров требуют проверки. Одинаковые CVE из CLI и Maven не являются разными CVE.</p>'
    f'<p>Записей: {len(rows)}. Уникальных CVE в SCA: {summary["sca_unique_cves"]}.</p>'
    f'<table><thead><tr>{table_head}</tr></thead><tbody>{table_body}</tbody></table>'
    '</body></html>'
)
(out_dir / "unified-report.html").write_text(document, encoding="utf-8")
print(json.dumps(summary, ensure_ascii=False, indent=2))
print(f"Отчёты сохранены: {out_dir}")
PYTHON_EOF
