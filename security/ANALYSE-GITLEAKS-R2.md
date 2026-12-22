# Analyse des 5 détections gitleaks — run 51086372577

Méthode, sans divulgation de valeur :
- lecture de chaque fichier au **commit exact de la détection**, puis vérification de son usage actuel ;
- reconstruction de l'empreinte gitleaks complète (`commit:fichier:règle:ligne`) ; les 5 empreintes reconstruites donnent exactement les identifiants courts du rapport masqué ;
- recherche de chaque valeur hors de `tests/` dans le code applicatif (`app/`, `scripts/`, `alembic/`) : **aucune occurrence**.

**Conclusion : aucun secret réel.** Aucune révocation ni rotation n'est nécessaire. Les exceptions sont ciblées par empreinte exacte, ce qui donne les garanties suivantes :
- elles ne couvrent ni une autre ligne, ni un autre commit, ni un autre fichier ;
- elles expirent le 2027-06-30 ;
- toute nouvelle détection reste bloquante, ce que prouve `ci/tests/test_secret_exceptions.py`.

| id | Fichier : ligne (commit) | Nature, sans la valeur | Preuve | Risque réel | Traitement |
|---|---|---|---|---|---|
| 16455ae12d2f | backend `tests/test_error_headers.py:14` (563d49a) | Constante sentinelle `SECRET`, chaîne majuscule préfixée `TP13_SYNTHETIC`, jamais un format de jeton | Elle sert à vérifier qu'elle **n'apparaît pas** dans les en-têtes d'erreur ; aucune occurrence hors `tests/` | Nul : n'ouvre l'accès à aucun service | Exception justifiée |
| 0475a753f0db | backend `tests/test_secure_http.py:24` (563d49a) | Constante sentinelle préfixée `TP13_ASGI_SYNTHETIC` | Placée dans un scope ASGI factice (`127.0.0.1`) pour prouver qu'elle est absente des journaux ; aucune occurrence hors `tests/` | Nul | Exception justifiée |
| fbbdec6b0d00 | backend `tests/test_analytics_cursor_crypto.py:11` (e757ddc) | Clé de test de `CursorCodec`, nommée explicitement « synthétique, pour les tests » | En production, `app/analytics/config.py` lit `ANALYTICS_CURSOR_SECRET` dans l'environnement, **sans valeur par défaut**, et refuse moins de 32 octets ; aucune occurrence hors `tests/` | Faible : seulement si la production avait été configurée avec cette valeur publique. **Contrôle ajouté à la recette** (comparaison d'empreintes, sans affichage) | Exception justifiée et contrôle en production |
| 837cecb04625 | backend `app/analytics/ana04_components.json:2` (e757ddc) | **Empreinte SHA-256** (64 caractères hexadécimaux) sous la clé `_base_openapi_sha256` ; détectée parce que le nom contient `api` | Recalcul : le SHA-256 de `analytics-evidence/ANA-04/evidence/openapi-analytics-v1.json` est identique, ainsi que celui de son instantané de préclôture. C'est un contrôle d'intégrité d'un contrat public. La ligne 4 (`_source_sha256`) correspond de même à `amended-components.json` | Nul : une empreinte de document public n'est pas un secret | Exception justifiée |
| 2e6a27f76e5a | frontend `src/features/settings/settings.test.tsx:86` (ac89b8c) | JWT **factice** de test | En-tête `{"alg":"HS256"}` ; charge `{"sub":"1","exp":…}`, sans rôle. Le segment de signature est un mot littéral de 9 caractères, **non décodable en base64url**, alors qu'une signature HS256 en compte 43 : aucune clé ne peut le valider. Le test vérifie justement que le jeton n'est jamais affiché | Nul : rejeté par toute vérification de signature | Exception justifiée |

## Contrôle de production lié (ajouté à la recette, en lecture seule)

```bash
ssh cloudguard 'cd /opt/cloudguard && docker compose exec -T backend python -c "import os,hashlib; v=os.environ.get(\"ANALYTICS_CURSOR_SECRET\",\"\").encode(); print(\"CURSOR_SECRET_IS_TEST_VALUE=\"+str(hashlib.sha256(v).hexdigest()==\"09ba43fbc766fa6e749ff4f6e1ff81f9c047fd466b705b6f8b5b03c7c358a031\"))"'
```

(`09ba43fbc766fa6e…` est le SHA-256 de la valeur de test publique ; la valeur de production n'est jamais affichée.)

Attendu : `CURSOR_SECRET_IS_TEST_VALUE=False`. Si le résultat est `True`, il faut faire une rotation de `ANALYTICS_CURSOR_SECRET` avant la livraison.
