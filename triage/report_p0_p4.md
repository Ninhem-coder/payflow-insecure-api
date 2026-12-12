# Rapport de priorisation P0–P4 — Mock enrichi vs Trivy réel

Formule : **Score = Contexte actif (1–3) × Sévérité (1–3) × Exploitabilité réelle (0–3)**

## 1. Synthèse comparative

| Priorité | SLA | Mock enrichi | Trivy réel |
|:---:|---|---:|---:|
| P0 | < 24h | 2 | 0 |
| P1 | 7 jours | 2 | 0 |
| P2 | 30 jours | 2 | 12 |
| P3 | 90 jours | 3 | 16 |
| P4 | Clôturé | 3 | 0 |
| **Total** | | **12** | **28** |

### Métadonnées disponibles selon la source

| Métadonnée | Mock enrichi | Trivy brut |
|---|:---:|:---:|
| Sévérité / CVSS | ✅ | ✅ |
| Version corrigée | ❌ | ✅ |
| Contexte d'actif (exposition Internet, criticité) | ✅ | ❌ (valeur par défaut imposée) |
| Exploitation active (CISA KEV) | ✅ | ❌ |
| Atteignabilité du code (Reachability) | ✅ | ❌ |

> Sans enrichissement, toutes les alertes Trivy reçoivent `NO_KNOWN_EXPLOIT` (×1) : une CVE activement exploitée est sous-priorisée, et une CVE CRITICAL non atteignable ne peut jamais descendre en P4. Le CVSS brut mesure la gravité théorique, pas le risque réel.

## 2. Classement détaillé — Mock enrichi (`vuln_export.json`)

| Rang | CVE | Paquet | Version | Actif | Contexte | Sévérité (CVSS) | Exploitabilité | Score | Priorité | SLA |
|---:|---|---|---|---|---|---|---|---:|:---:|---|
| 1 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-auth-gateway | INTERNET_FACING_CRITICAL (3) | CRITICAL (9.1) | CISA_KEV_EXPLOITED (3) | **27** | **P0** | < 24h |
| 2 | CVE-2024-47874 | starlette | 0.35.1 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (8.7) | CISA_KEV_EXPLOITED (3) | **18** | **P0** | < 24h |
| 3 | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE (2) | CRITICAL (9.0) | PUBLIC_POC (2) | **12** | **P1** | 7 jours |
| 4 | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | PUBLIC_POC (2) | **12** | **P1** | 7 jours |
| 5 | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE (2) | HIGH (7.1) | PUBLIC_POC (2) | **8** | **P2** | 30 jours |
| 6 | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.4) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 7 | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-billing-batch | INTERNAL_BATCH (1) | HIGH (7.2) | PUBLIC_POC (2) | **4** | **P3** | 90 jours |
| 8 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-backoffice-intranet | INTERNAL_SENSITIVE (2) | MEDIUM (5.3) | PUBLIC_POC (2) | **4** | **P3** | 90 jours |
| 9 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-billing-batch | INTERNAL_BATCH (1) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **2** | **P3** | 90 jours |
| 10 | CVE-2024-47081 | requests | 2.31.0 | payflow-billing-batch | INTERNAL_BATCH (1) | LOW (3.7) | NO_KNOWN_EXPLOIT (1) | **1** | **P4** | Clôturé |
| 11 | CVE-2024-3094 | xz-utils | 5.6.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | CRITICAL (10.0) | UNREACHABLE (0) | **0** | **P4** | Clôturé |
| 12 | CVE-2023-35116 | jackson-databind | 2.14.0 | payflow-backoffice-intranet | INTERNAL_SENSITIVE (2) | CRITICAL (9.8) | UNREACHABLE (0) | **0** | **P4** | Clôturé |

## 3. Classement détaillé — Trivy réel (`payflow-insecure-api`, requirements.txt initial)

| Rang | CVE | Paquet | Version | Actif | Contexte | Sévérité (CVSS) | Exploitabilité | Score | Priorité | SLA |
|---:|---|---|---|---|---|---|---|---:|:---:|---|
| 1 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (8.1) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 2 | CVE-2026-97687 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (8.1) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 3 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 4 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 5 | CVE-2026-24486 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 6 | CVE-2026-42561 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 7 | CVE-2026-53539 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 8 | CVE-2025-66418 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 9 | CVE-2025-66471 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 10 | CVE-2026-21441 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 11 | CVE-2026-97689 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (7.5) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 12 | CVE-2026-44431 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | HIGH (5.3) | NO_KNOWN_EXPLOIT (1) | **6** | **P2** | 30 jours |
| 13 | CVE-2024-56201 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (8.8) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 14 | CVE-2025-27516 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (8.8) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 15 | CVE-2024-56326 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (7.8) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 16 | CVE-2025-71176 | pytest | 8.0.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (6.8) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 17 | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (6.5) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 18 | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (6.1) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 19 | CVE-2025-50181 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (6.1) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 20 | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (5.6) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 21 | CVE-2026-25645 | requests | 2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (5.5) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 22 | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (5.4) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 23 | CVE-2026-40347 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (5.3) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 24 | CVE-2026-53537 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | LOW (5.3) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 25 | CVE-2024-47081 | requests | 2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (5.3) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 26 | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | MEDIUM (4.2) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 27 | CVE-2026-53538 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | LOW (3.7) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
| 28 | CVE-2026-53540 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL (3) | LOW (3.7) | NO_KNOWN_EXPLOIT (1) | **3** | **P3** | 90 jours |
