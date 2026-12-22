# Politique de sécurité CI/CD CloudGuard — GL14.04-R2

Ce document s'applique aux workflows `gl14-04-release-readiness.yml` et `gl14-04-publish.yml`.
GitLab reste la source officielle. Cette politique ne remplace ni les pipelines GitLab ni leurs protections.

## 1. Codes de sortie

`ci/security_policy.py` renvoie trois codes, ce qui permet de distinguer une panne d'outil d'un constat.

| Code | Signification | Effet |
|---|---|---|
| 0 | PASS | La publication reste possible. |
| 10 | VIOLATION : un secret confirmé ou une vulnérabilité bloquante | Le job échoue. Il n'y a pas d'image candidate. |
| 20 | SCANNER_ERROR : rapport absent, invalide, non masqué, ou outil en échec | Le job échoue. L'absence de résultat ne vaut jamais PASS. |

Les scanners (gitleaks, Trivy, Semgrep) sont lancés de façon à ne pas échouer sur un constat (`--exit-code 0`, ou un code de retour vérifié).
Un code non nul de leur part signifie donc une erreur d'exécution, convertie en code 20.

## 2. Secrets (GL14-R01)

- Outil : gitleaks 8.30.1, binaire vérifié par SHA-256. Il analyse tout l'historique Git de la branche `main` GitLab jusqu'au SHA qualifié.
- Masquage : `--redact` est obligatoire. Le contrôle refuse avec le code 20 tout rapport dont un champ `Secret` ou `Match` contient une valeur non masquée. Le journal n'affiche que la règle, le fichier, la ligne et un identifiant court (12 caractères du SHA-256 de l'empreinte gitleaks).
- Publication du rapport : le rapport brut gitleaks est écrit hors de l'espace publié. Il n'est copié dans les artefacts que si la politique a prouvé qu'il est entièrement masqué (codes 0 ou 10). En cas d'erreur de masquage (code 20), seul le résumé (règle, fichier, ligne) est publié.
- Blocage : tout constat CONFIRMED donne le code 10, ce qui fait échouer `source-security` et donc `images`.
- Faux positif : il est ajouté à `security/secret-exceptions.json` par une modification versionnée par le propriétaire.

```json
[{"fingerprint": "<empreinte gitleaks complète>",
  "justification": "Jeton factice de test, jamais valide, présent dans tests/fixtures (≥ 20 caractères)",
  "approved_by": "lallene",
  "expires": "2027-03-31"}]
```

Une exception expirée est ignorée et signalée par `EXCEPTION_EXPIRED` : le constat redevient bloquant.
Un vrai secret ne doit jamais faire l'objet d'une exception. Il doit être révoqué, puis traité dans GitLab.

## 3. Vulnérabilités d'image (GL14-R02)

Le scanner est Trivy 0.77.0, dont l'archive est vérifiée par SHA-256. Il analyse l'archive `docker save` exacte qui sera publiée.

| Sévérité | Correctif disponible | Décision |
|---|---|---|
| CRITICAL | oui ou non | Bloquant (code 10), sauf exception approuvée et non expirée |
| HIGH | oui | Bloquant (code 10), sauf exception approuvée et non expirée |
| HIGH | non | Non bloquant : `REVIEW_WITHIN_30_DAYS`, à revoir sous 30 jours |
| MEDIUM et inférieur | — | Rapport seulement |

Format d'une exception (`security/vulnerability-exceptions.json`) :

```json
[{"id": "CVE-2026-XXXXX", "package": "openssl",
  "justification": "Bibliothèque présente dans l'image mais fonction vulnérable non atteignable ; suivi upstream",
  "approved_by": "lallene", "expires": "2027-01-31"}]
```

Les rapports suivants sont conservés comme artefacts : `trivy-<c>.json` (complet), `sbom-<c>.cdx.json` (CycloneDX), `trivy-<c>-high-critical.txt`, `policy-<c>.json` et `base-images.txt`.
En cas d'échec de la politique, les rapports sont tout de même conservés 7 jours.

## 4. SAST

- Outil : Semgrep 1.190.0, installé avec `pip --require-hashes --no-deps`. Le verrouillage cible Python 3.12, linux x86_64 (`ubuntu-24.04`). Les règles sont celles de `semgrep/semgrep-rules` au commit `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3`.
- Le rapport brut peut recopier des lignes de code, donc d'éventuels secrets. Il n'est jamais publié. Seule une copie assainie est publiée : sans lignes de code, sans valeurs de métavariables et sans correctifs proposés.
- Une erreur fatale de Semgrep est une erreur d'outil (code 20).
- Constats graves (sévérité ERROR, CRITICAL ou HIGH) : ils ne bloquent pas l'analyse, mais ils imposent une **revue humaine avant publication**.
  - Release-readiness calcule une empreinte de revue sur 16 caractères hexadécimaux, à partir de la liste triée `règle|fichier|ligne`, et l'inscrit dans `identity.json`.
  - Le workflow de publication refuse de publier tant que l'entrée `sast_review` n'est pas exactement cette empreinte. S'il n'y a aucun constat grave, l'entrée attendue est `AUCUN`.
  - Tout changement de l'ensemble des constats change l'empreinte. Une revue faite sur un autre ensemble ne vaut donc pas pour celui-ci.

## 5. Qualité (SonarCloud)

Le Quality Gate « Sonar way » est appliqué sans modification et reste bloquant.
Il n'est ni assoupli ni contourné. Un défaut jugé faux positif se traite dans SonarCloud, par une revue « Safe » ou « Accepted » justifiée, jamais par un changement du Quality Gate.
