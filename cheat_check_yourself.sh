#!/usr/bin/env bash
# Пункт 15: повторный запуск, без перезаписи отчётов из предыдущих пунктов.
set -euo pipefail
cd "$(dirname -- "$0")"
root=$PWD
fail() { printf 'Стоп: %s\n' "$*" >&2; exit 1; }
for tool in docker curl semgrep checkov dependency-check mvn python3; do
  command -v "$tool" >/dev/null || fail "не найдена команда $tool"
done
compose=(docker compose -p lab07-repo-selfcheck15 -f "$root/docker-compose.yml")
docker compose version
db="$HOME/.cache/appsec-lab07/dependency-check-13.0.0"
suppression=${LAB07_SUPPRESSION:-sca/suppressions.xml}
generator=sca/generate_unified_report.fixed.sh
[[ -r $generator ]] || generator=sca/generate_unified_report.sh
for file in "$generator" "$db/odc.mv.db" "$suppression" sca/pom.xml sast/{custom-rules,semgrep-rules}.yml; do
  [[ -s $file ]] || fail "нет файла $file. Для исключения из п. 11 можно указать LAB07_SUPPRESSION=путь/к/файлу.xml"
done
compgen -G 'sca/lib/*.jar' >/dev/null || fail 'нет JAR в sca/lib (пункт 6)'
"${compose[@]}" config --format json | python3 -c '
import json, sys
s = json.load(sys.stdin)["services"]["vulnerable-app"]
ports = s.get("ports", [])
if s.get("container_name") or s.get("network_mode") == "host":
    sys.exit("Для отдельного проекта нужен сервис без container_name и без host-сети.")
if not ports or any(p.get("host_ip") != "127.0.0.1" for p in ports) or not any(
    str(p.get("published")) == "8080" and str(p.get("target")) == "8080" for p in ports
):
    sys.exit("В docker-compose.yml укажи у vulnerable-app ports: [\"127.0.0.1:8080:8080\"].")
'

mkdir -p selfcheck-15
run=$(mktemp -d "$root/selfcheck-15/run.XXXXXX")
mkdir -p "$run/sast" "$run/sca/dependency-check-report"
printf 'Результаты этого запуска: %s\n' "$run"

"${compose[@]}" up -d --build --wait --wait-timeout 90 vulnerable-app
"${compose[@]}" ps vulnerable-app
curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8080/
printf '\n'
"${compose[@]}" stop vulnerable-app

semgrep scan --config sast/semgrep-rules.yml --config sast/custom-rules.yml \
  --include 'vulnerable-app/**' --exclude 'selfcheck-15/**' \
  --json --output "$run/sast/semgrep-report.json" .
checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json \
  > "$run/sast/checkov-report.json"

dependency-check --project lab07-vulnerable-app \
  --scan vulnerable-app --scan sca/lib --enableExperimental --disableOssIndex \
  --data "$db" --noupdate --suppression "$suppression" --format HTML --format JSON \
  --out "$run/sca/dependency-check-report"

# В учебном POM путь к отчётам задан относительно project.basedir.
# Запускаем копию POM, чтобы не перезаписать Maven-отчёт из пункта 6.
cp -- sca/pom.xml "$run/sca/pom.xml"
maven_rc=0
mvn -B -ntp -f "$run/sca/pom.xml" org.owasp:dependency-check-maven:13.0.0:check \
  > "$run/maven.log" 2>&1 || maven_rc=$?
if (( maven_rc != 0 )); then
  if (( maven_rc == 1 )) && grep -Fq 'vulnerabilities that have a CVSS score greater than or equal to' "$run/maven.log"; then
    echo 'Maven: сборка отклонена по порогу CVSS; проверяем полученный отчёт.'
  else
    tail -n 20 "$run/maven.log" >&2
    fail "ошибка Maven, код $maven_rc"
  fi
fi
[[ -s "$run/sca/maven-dependency-check-report/dependency-check-report.json" ]] ||
  fail "нет нового JSON Maven: см. $run/maven.log и outputDirectory в sca/pom.xml"

cp -- "$generator" "$run/sca/generate_unified_report.sh"
(cd "$run" && bash sca/generate_unified_report.sh)
out="$run/sca/unified-reports"
for ext in json csv html; do
  [[ -s "$out/unified-report.$ext" ]] || fail "нет сводного отчёта $ext"
done
python3 - "$out/unified-report.json" <<'PY'
import json
import sys
from pathlib import Path

r = json.loads(Path(sys.argv[1]).read_text())
s, c = r["semgrep"], r["checkov"]["summary"]
files = {Path(p).as_posix() for p in s["paths"]["scanned"]}
if s["errors"] or not {"vulnerable-app/app.py", "vulnerable-app/config.yaml"} <= files:
    sys.exit("Semgrep: ошибка или проверены не все файлы.")
if c["resource_count"] != 1 or c["parsing_errors"] or c["skipped"] or not c["passed"]:
    sys.exit("Checkov: Dockerfile не прошёл полную проверку.")
counts = r["summary"]["findings_by_tool"]
print("Сработки:", counts)
if s["results"] or c["failed"] or counts["Semgrep"] or counts["Checkov"]:
    sys.exit("В итоговом отчёте остались SAST-находки.")
if not all(counts[t] > 0 for t in ("Dependency-Check CLI", "Dependency-Check Maven")):
    sys.exit("Нет ожидаемых SCA-находок, проверь исходные отчёты.")
PY
printf 'Самопроверка пройдена. JSON, CSV и HTML: %s\n' "$out"
