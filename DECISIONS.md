# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *(Your Name(s))*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** `.env` (clés AWS, Stripe, Anthropic, mot de passe PostgreSQL), « supprimé » mais lisible dans l'historique, retiré de tous les commits (`--path .env --invert-paths`). `JWT_SIGNING_KEY` et `STRIPE_WEBHOOK_SECRET` de `app/config.py` remplacés par `***REMOVED***` (`--replace-text`), puis `push --force`. Le code lit désormais `os.getenv()` (GitHub Secrets). Gitleaks ratait 3 secrets du `.env` que TruffleHog complétait : outils complémentaires.
* **TruffleHog active verification proof:** *fine-grained PAT* **sans aucune permission**, commité sur une branche locale jamais poussée → `trufflehog --only-verified` : **`Verified`**. Révoqué en < 2 min, même commit rescanné → **`0 verified`**. L'historique n'a pas changé : **seule la révocation neutralise la clé**. La purge ne nettoie pas les clones, forks et caches : on révoque toujours avant de purger.
* **`.gitleaks.toml` allowlist rationale:** clé factice `sk_test_51PayFlowUnitTestMockKey0…` de `tests/test_api.py`. `[[allowlists]]` avec `condition = "AND"` : **ce fichier ET cette valeur exacte** seulement. Un `paths = ['tests/']` laisserait passer tout vrai secret futur dans ce dossier. Contre-test : la même clé dans un autre fichier reste détectée.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** `GET /invoices/{invoice_id}/etag` — `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (ligne 72).
* **Source → Sink Analysis & Business Rationale:** la valeur hachée (`invoice_id:amount:currency`) ne contient aucun secret ; le sink `hashlib.md5()` produit un **ETag de cache HTTP**. Aucune propriété de sécurité n'en dépend : une collision donnerait au pire un cache périmé. Le format MD5 est un contrat d'API vérifié par `test_invoice_cache_etag_format`. Requalification **sur la ligne** (`# nosemgrep: <rule-id> -- justification`), sans désactiver la règle globalement, puis alerte SARIF triée *False positive* dans GitHub. À l'inverse, la SQLi n'était pas détectée par `p/python` (faux négatif), corrigée après revue manuelle.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** `urllib3` (7 CVE HIGH), jamais importée dans `app/`, est une **transitive** de `requests`, figée à `1.26.16` dans `requirements.txt` donc bloquée sur une version vulnérable. `starlette`, socle de `fastapi`, était **absente** du fichier, donc **invisible pour Trivy** : elle est désormais déclarée. Résultat : 28 CVE (12 HIGH) → **0**, pytest 6/6. Aucun `.trivyignore` : toutes les CVE avaient un correctif compatible.
* **Reachability assessment methodology:** (1) chercher les imports dans le code métier (`requests`/`urllib3` : aucun) ; (2) vérifier ce que le **framework** appelle à notre place (leçon de Log4Shell) : FastAPI charge `python-multipart` dès qu'une route utilise `Form`/`UploadFile`, aucune aujourd'hui, mais le premier endpoint d'upload la rendrait atteignable (**Code Drift**) ; (3) en cas de requalification : preuve écrite, `.trivyignore` avec date d'expiration, surveillance des nouveaux commits.


---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1 800 (`python:3.12` complète) | **122** (distroless, ≈ −93 %) |
| **Runtime User (`UID`)** | `root (0)` | **`nonroot (65532)`** |
| **Shell / `curl` / `nc` Present** | Yes (+ `wget`, `vim`) | **No** (aucun shell) |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 167 / 1 | **0 / 0** |

CVE comptées avec `--ignore-unfixed` (correctif disponible). La 1re version durcie (`python3-debian12:nonroot`) gardait **48 HIGH** : paquets système de l'image de base non reconstruite. Passage à `python3-debian13:nonroot` (Python 3.13, builder `python:3.13-slim-trixie`) → 0. Une image minimale ne se met pas à jour seule : la gate `trivy-image` le détecte.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** `triage/prioritize.py` applique **Contexte (1–3) × CVSS (1–3) × Exploitabilité (0–3)** aux deux sources (`triage/report_p0_p4.md`). **Mock enrichi** (12) : 2 P0, 2 P1, 2 P2, 3 P3, 3 P4. **Trivy réel** (28) : 0 P0, 0 P1, 12 P2, 16 P3, 0 P4. Trivy ne fournit ni l'**exposition de l'actif**, ni le statut **CISA KEV**, ni l'**atteignabilité** : sans enrichissement, toutes ses CVE reçoivent `NO_KNOWN_EXPLOIT` (×1) et le contexte par défaut, donc **rien ne peut monter en P0 ni descendre en P4**. Exemple : `CVE-2024-24762` (`python-multipart`) est **P0** (3×3×3 = 27) dans le mock car exploitée (KEV) sur une passerelle exposée, mais seulement **P2** (6) en Trivy brut ; et notre analyse C3 la montre non atteignable dans `app/` (aucun `Form`/`UploadFile`), donc P4 ici. À l'inverse, `CVE-2024-3094` (xz-utils, **CVSS 10.0**) tombe en **P4** car `UNREACHABLE` (×0) : le CVSS mesure la gravité théorique, le score mesure le **risque réel**.

