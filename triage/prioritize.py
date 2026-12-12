#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


PRIORITY_MATRIX = [
    # (score minimum, priorité, SLA, action)
    (18, "P0", "< 24h", "Correctif d'urgence / mitigation immédiate (WAF, désactivation)"),
    (12, "P1", "7 jours", "Correctif planifié dans le sprint en cours"),
    (6, "P2", "30 jours", "Correctif dans le cycle de release normal"),
    (2, "P3", "90 jours", "Backlog sécurité, traiter lors de la prochaine montée de version"),
    (0, "P4", "Clôturé", "Clôturé : faux positif / code non atteignable (documenter)"),
]

# Trivy ne fournit pas ces métadonnées : on ne peut les ajouter qu'en enrichissant
# manuellement (CISA KEV, analyse d'atteignabilité). Clé = CVE ID.
TRIVY_ENRICHMENT: Dict[str, str] = {
    # "CVE-2024-24762": "PUBLIC_POC",
}


def _cvss_v3(vuln: Dict[str, Any]) -> float:
    """Retourne le meilleur score CVSS v3 disponible dans un résultat Trivy (NVD prioritaire)."""
    cvss = vuln.get("CVSS") or {}
    for source in ("nvd", "ghsa", "redhat"):
        score = (cvss.get(source) or {}).get("V3Score")
        if score is not None:
            return float(score)
    for data in cvss.values():
        if data.get("V3Score") is not None:
            return float(data["V3Score"])
    return 0.0


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """Normalise le rapport Trivy (JSON ou SARIF) au schéma de vuln_export.json."""
    findings: List[Dict[str, Any]] = []
    seen = set()

    if trivy_json_path.exists():
        report = json.loads(trivy_json_path.read_text(encoding="utf-8"))
        for result in report.get("Results", []) or []:
            for v in result.get("Vulnerabilities", []) or []:
                key = (v["VulnerabilityID"], v["PkgName"])
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "cve_id": v["VulnerabilityID"],
                    "package": v["PkgName"],
                    "installed_version": v.get("InstalledVersion", "?"),
                    "fixed_version": v.get("FixedVersion", ""),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": v.get("Severity", "LOW").upper(),
                    "cvss_score": _cvss_v3(v),
                    "exploitability": TRIVY_ENRICHMENT.get(v["VulnerabilityID"], "NO_KNOWN_EXPLOIT"),
                    "notes": f"Trivy brut ({result.get('Target', '?')}) — aucune donnée KEV/reachability",
                })
        return findings

    if trivy_sarif_path.exists():
        sarif = json.loads(trivy_sarif_path.read_text(encoding="utf-8"))
        for run in sarif.get("runs", []):
            rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for res in run.get("results", []):
                rule_id = res.get("ruleId", "UNKNOWN")
                rule = rules.get(rule_id, {})
                props = rule.get("properties", {})
                tags = [t.upper() for t in props.get("tags", [])]
                severity = next((t for t in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if t in tags), "LOW")
                text = res.get("message", {}).get("text", "")
                package = text.split("Package: ")[1].split("\n")[0].strip() if "Package: " in text else "?"
                key = (rule_id, package)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "cve_id": rule_id,
                    "package": package,
                    "installed_version": "?",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": severity,
                    "cvss_score": float(props.get("security-severity", 0) or 0),
                    "exploitability": TRIVY_ENRICHMENT.get(rule_id, "NO_KNOWN_EXPLOIT"),
                    "notes": "Trivy SARIF brut — aucune donnée KEV/reachability",
                })
        return findings

    raise FileNotFoundError(
        f"Aucun rapport Trivy trouvé ({trivy_json_path.name} ou {trivy_sarif_path.name}). "
        "Lancez : trivy fs --scanners vuln --format json --output triage/trivy_initial_report.json ."
    )


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES.get(vuln.get("asset_context", ""), 1)
    sev_score = SEVERITY_SCORES.get(str(vuln.get("severity", "")).upper(), 1)
    exp_score = EXPLOITABILITY_SCORES.get(vuln.get("exploitability", ""), 1)
    total_score = ctx_score * sev_score * exp_score

    for threshold, priority, sla, action in PRIORITY_MATRIX:
        if total_score >= threshold:
            break

    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


def _count(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {p: 0 for p in ("P0", "P1", "P2", "P3", "P4")}
    for r in results:
        counts[r["priority"]] += 1
    return counts


def _table(results: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| Rang | CVE | Paquet | Version | Actif | Contexte | Sévérité (CVSS) | Exploitabilité | Score | Priorité | SLA |",
        "|---:|---|---|---|---|---|---|---|---:|:---:|---|",
    ]
    for i, r in enumerate(results, 1):
        lines.append(
            f"| {i} | {r['cve_id']} | {r['package']} | {r.get('installed_version', '?')} | "
            f"{r.get('asset_name', '?')} | {r['asset_context']} ({r['ctx_score']}) | "
            f"{r['severity']} ({r.get('cvss_score', 0)}) | {r['exploitability']} ({r['exp_score']}) | "
            f"**{r['score']}** | **{r['priority']}** | {r['sla']} |"
        )
    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    mock_counts, trivy_counts = _count(mock_results), _count(trivy_results)
    sla = {p: s for _, p, s, _ in PRIORITY_MATRIX}
    out = [
        "# Rapport de priorisation P0–P4 — Mock enrichi vs Trivy réel",
        "",
        "Formule : **Score = Contexte actif (1–3) × Sévérité (1–3) × Exploitabilité réelle (0–3)**",
        "",
        "## 1. Synthèse comparative",
        "",
        "| Priorité | SLA | Mock enrichi | Trivy réel |",
        "|:---:|---|---:|---:|",
    ]
    for p in ("P0", "P1", "P2", "P3", "P4"):
        out.append(f"| {p} | {sla[p]} | {mock_counts[p]} | {trivy_counts[p]} |")
    out += [
        f"| **Total** | | **{len(mock_results)}** | **{len(trivy_results)}** |",
        "",
        "### Métadonnées disponibles selon la source",
        "",
        "| Métadonnée | Mock enrichi | Trivy brut |",
        "|---|:---:|:---:|",
        "| Sévérité / CVSS | ✅ | ✅ |",
        "| Version corrigée | ❌ | ✅ |",
        "| Contexte d'actif (exposition Internet, criticité) | ✅ | ❌ (valeur par défaut imposée) |",
        "| Exploitation active (CISA KEV) | ✅ | ❌ |",
        "| Atteignabilité du code (Reachability) | ✅ | ❌ |",
        "",
        "> Sans enrichissement, toutes les alertes Trivy reçoivent `NO_KNOWN_EXPLOIT` (×1) : une CVE "
        "activement exploitée est sous-priorisée, et une CVE CRITICAL non atteignable ne peut jamais "
        "descendre en P4. Le CVSS brut mesure la gravité théorique, pas le risque réel.",
        "",
        "## 2. Classement détaillé — Mock enrichi (`vuln_export.json`)",
        "",
        *_table(mock_results),
        "",
        "## 3. Classement détaillé — Trivy réel (`payflow-insecure-api`, requirements.txt initial)",
        "",
        *_table(trivy_results),
        "",
    ]
    output_path.write_text("\n".join(out), encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
