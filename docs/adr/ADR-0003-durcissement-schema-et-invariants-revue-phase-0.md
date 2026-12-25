# ADR-0003 — Durcissement du schéma et des invariants après la revue de la Phase 0

| Champ         | Valeur                                                                                                                           |
| :------------ | :------------------------------------------------------------------------------------------------------------------------------- |
| Statut        | Accepté par l'Architecte & Sécurité OIDC (spécification, section 10.2) ; aucune décision figée `DEC-01` à `DEC-04` n'est touchée |
| Date          | 25 décembre 2026                                                                                                                 |
| Auteur        | Architecte & Sécurité OIDC                                                                                                       |
| Concerne      | `packages/db`, `packages/crypto`, `packages/contracts`, puis `apps/idp-api` en Phases 1 et 2                                     |
| Spécification | Amendements A1 à A12, à appliquer à la version 1.1.0 ; révision `MINOR` (ajout d'exigences), soit 1.2.0                          |
| Origine       | Revue de sécurité de `@authbase/crypto` (PR #2, tête `008c1c0`) et de `@authbase/db` (PR #3, tête `e5df330`)                     |

## Contexte

La revue de sécurité des deux premiers packages de la Phase 0 a montré que plusieurs garanties de la
spécification ne tenaient pas, ou ne tenaient que par la vigilance du code appelant. Les constats
qui demandent de modifier la spécification sont les suivants. « Reproduit » signifie que le cas a
été exécuté contre le code des deux têtes relues, sur PostgreSQL 16 ; « déduit » qu'il découle de la
lecture.

| #   | Constat                                                                                                                                                                                                                                                                   | Preuve    | Garantie en cause                  |
| :-- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :-------- | :--------------------------------- |
| D-1 | `signing_keys.public_jwk` accepte un JWK privé, une chaîne JSON, un tableau, et un JWK d'un autre `kid`. Le type de la colonne refuse le JWK public de `@authbase/crypto` et accepte un JWK privé désérialisé.                                                            | Reproduit | `SEC-04`, `SEC-09`, table 8        |
| D-2 | `audit_logs` est réécrite par ses clés étrangères (`ON DELETE SET NULL`), y compris sous un rôle limité à `INSERT, SELECT` : supprimer un client, une session ou un compte efface l'identifiant de toutes ses entrées.                                                    | Reproduit | Table 9 (ajout seul), `FR-ACCT-05` |
| D-3 | La liste de `revoked_reason` ne couvre ni la révocation d'une session, ni le changement de mot de passe, ni le rejeu d'un code. Une valeur hors liste fait échouer toute la requête de révocation ; `revoked_reason` peut être renseigné sans `revoked_at`, et l'inverse. | Reproduit | `FR-ACCT-02`, `FR-AUTH-08`, 3.2    |
| D-4 | Les colonnes de digest, de hash et de chiffré acceptent du clair : mot de passe, jeton brut, secret client, JWK privé.                                                                                                                                                    | Reproduit | `SEC-03`, `SEC-04`, `SEC-05`       |
| D-5 | Les colonnes `text[]` acceptent un élément `NULL` : `redirect_uris = {NULL}` satisfait `cardinality >= 1`, et `'openid' = ANY(ARRAY[NULL,'profile'])` vaut `NULL`, ce qui satisfait la contrainte de la spécification.                                                    | Reproduit | Table 4, `SEC-08`                  |
| D-6 | Une erreur de requête du pilote porte dans son message les valeurs liées (email, hash du mot de passe) et, dans `cause.detail`, la clé ou la ligne en cause. Le masquage de `pino` travaille par chemin de propriété et ne retire rien d'une chaîne.                      | Reproduit | `SEC-14`                           |
| X-1 | La politique de mot de passe est évaluée sur la chaîne brute, le hash sur sa forme NFKC : un mot de passe compromis écrit en caractères de pleine chasse passe la politique et se vérifie ensuite avec sa forme ordinaire.                                                | Reproduit | `FR-AUTH-02`                       |
| X-2 | Horodatages à la microseconde en base, curseur de pagination à la milliseconde : les lignes écrites dans la même transaction que la dernière ligne d'une page sont sautées.                                                                                               | Reproduit | `FR-ADM-05`, `FR-ACCT-04`          |
| X-5 | Rien ne lie la version écrite dans l'enveloppe (`v<n>:`) à la colonne `encryption_key_version` : un écart ferait oublier une clé lors d'une rotation de la clé maître.                                                                                                    | Déduit    | `SEC-04`                           |
| C-2 | La forme de normalisation n'est fixée ni par la spécification ni par un test : la remplacer par NFC ne fait échouer aucun test, et invaliderait des mots de passe une fois des comptes créés.                                                                             | Reproduit | `FR-AUTH-02`, `SEC-03`             |
| C-5 | Deux mots de passe qui ne diffèrent que par un substitut UTF-16 isolé se vérifient l'un l'autre : l'encodage UTF-8 les remplace tous deux par U+FFFD.                                                                                                                     | Reproduit | `FR-AUTH-02`                       |
| —   | Codes de récupération MFA : 50 bits, SHA-256 sans sel. Suffisant en ligne sous limite de débit ; hors ligne, après vol de la base, tous les codes de tous les comptes tombent en une passe.                                                                               | Déduit    | `SEC-05`, `FR-MFA-01`              |
| —   | L'AAD `mfa_totp:<userId>` laisse replacer l'ancien chiffré d'un utilisateur dans son nouveau facteur.                                                                                                                                                                     | Déduit    | `SEC-04`                           |
| —   | `public_jwk` n'est pas authentifié : un JWK public valide substitué dans la colonne serait publié. Un JWK substitué passe la validation de `@authbase/crypto` et diffère du JWK dérivé de la clé privée.                                                                  | Reproduit | `SEC-09`                           |

La PR #3 s'écartait en outre de la section 5.2 sur trois points, livrés sans ADR : le `CHECK` sur
`openid` réécrit avec `@>`, un `CHECK` sur `grant_types`, un `CHECK` sur `revoked_reason`. La
section 10.2 impose un ADR pour toute modification du schéma de données ou d'un invariant `SEC-*` :
celui-ci régularise ces trois écarts et porte les autres décisions.

## Options étudiées

| Sujet                                | Option écartée                                                         | Raison                                                                                                                                                                                                                  |
| :----------------------------------- | :--------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `public_jwk`                         | Liste noire : `NOT (public_jwk ?\| ARRAY['d','p','q','dp','dq','qi'])` | `?\|` ne regarde que les clés de premier niveau d'un objet : une chaîne JSON contenant un JWK privé et un tableau passent (reproduit). La liste blanche lie en plus le JWK au `kid` et à l'algorithme de la ligne.      |
| `audit_logs`                         | Garder les clés étrangères et retirer l'action (`NO ACTION`)           | La suppression d'un client, d'une session ou d'un compte échouerait dès qu'un événement les cite, ce qui contredit `FR-ADM-02` et `FR-ACCT-05`.                                                                         |
| `audit_logs`                         | Garder les clés étrangères, compter sur le rôle restreint              | PostgreSQL exécute les actions référentielles avec les droits du propriétaire de la table : le rôle restreint ne protège pas (reproduit).                                                                               |
| `revoked_reason`                     | Retirer le `CHECK` et laisser la colonne libre                         | Le motif sert à l'audit et à la réponse à incident ; une valeur libre finit par mentir sur la cause.                                                                                                                    |
| Formats des digests                  | Ne rien contraindre en base, s'en remettre aux services                | L'inversion de deux variables (jeton brut à la place de son digest) ne se voit alors nulle part. Un `CHECK` de format ne valide pas le contenu, il rend l'inversion impossible.                                         |
| Normalisation du mot de passe        | Aucune normalisation                                                   | Le même mot de passe saisi sur deux systèmes peut ne plus se vérifier. NIST SP 800-63B recommande NFKC ou NFKD.                                                                                                         |
| Normalisation du mot de passe        | NFC                                                                    | Laisse distinctes les formes de compatibilité (pleine chasse, ligatures) que l'utilisateur ne distingue pas à la saisie.                                                                                                |
| Clés RSA                             | Accepter tout module d'au moins 2048 bits et tout exposant impair      | AuthBase ne signe qu'avec des clés qu'il génère ; aucune route n'importe de clé. Restreindre à ce que la génération produit ne coûte rien et empêche qu'une clé faible substituée soit publiée.                         |
| Clé privée RSA partiellement altérée | Revalider la cohérence des composants CRT au chargement                | L'enveloppe est authentifiée : altérer un composant demande la clé maître. Essayé : avec `d`, `dp`, `qi` ou `q` altérés, aucune signature invalide n'est émise (OpenSSL 3.5 vérifie le résultat et recalcule sans CRT). |
| Codes de récupération                | Ajouter un sel par code, ou allonger les codes                         | Un sel ne change pas le coût de 2^50 essais par code ; allonger les codes dégrade leur saisie. Les placer dans l'enveloppe `SEC-04` n'ajoute aucun secret et leur donne la résistance du secret TOTP.                   |
| Précision des horodatages            | Garder la microseconde et porter le curseur à la microseconde          | `Date` n'a pas de microsecondes : il faudrait un type d'horodatage propre dans tous les contrats. La milliseconde en base suffit à tous les usages de la spécification.                                                 |

## Décision

### 1. Schéma de données (`@authbase/db`)

Règle appliquée pour « maintenant » : ce qui modifie des colonnes ou des contraintes existantes, ou
qu'il faudrait valider plus tard contre des données déjà écrites. La migration `0000` n'est
appliquée nulle part.

| #   | Point                                              | Décision                                                                                                                                                                                                                                       | Quand                                                   | Amendement |
| :-- | :------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------ | :--------- |
| 1   | `CHECK` sur `public_jwk`                           | Contrainte en liste blanche de membres, liée au `kid` et à l'algorithme de la ligne. Type de colonne fermé, structurellement compatible avec le JWK public de `@authbase/crypto`, sans dépendance entre les deux packages.                     | Maintenant                                              | A7         |
| 2   | Éléments `NULL` dans les `text[]`                  | `CHECK (array_position(col, NULL) IS NULL)` sur `redirect_uris`, `post_logout_redirect_uris`, `allowed_scopes`, `grant_types`, `consents.scopes`.                                                                                              | Maintenant                                              | A5         |
| 3   | `audit_logs` en ajout seul                         | Aucune clé étrangère ne part de `audit_logs`. `client_id` devient `text` et porte le `client_id` public. Un déclencheur `BEFORE UPDATE OR DELETE` lève une erreur ; en production, le rôle applicatif n'a que `INSERT, SELECT` sur la table.   | Maintenant, puis Phase 1 pour le déclencheur et le rôle | A8         |
| 4   | Liste `revoked_reason`                             | `CHECK` confirmé, liste complétée par `session_revoked`, `password_changed`, `code_reuse_detected` ; contrainte de cohérence avec `revoked_at`. `account_closed` (`FR-ACCT-05`) s'ajoutera avec la fonctionnalité, par une migration additive. | Maintenant                                              | A6         |
| 5   | Invariants écrits en prose                         | Partagé : voir le tableau suivant.                                                                                                                                                                                                             | Selon la ligne                                          | A4, A5, A7 |
| 6   | Trois écarts de la PR #3 à la section 5.2          | Confirmés tous les trois : `allowed_scopes @> ARRAY['openid']` à la place de `'openid' = ANY(allowed_scopes)` ; `CHECK` sur `grant_types` (sans lui, un flux déprécié peut être inscrit en base, menace E-11) ; `CHECK` sur `revoked_reason`.  | Maintenant                                              | A5, A6     |
| 7   | Précision des horodatages                          | `timestamptz(3)` sur toutes les colonnes d'horodatage. Changer la précision plus tard réécrirait toutes les tables.                                                                                                                            | Maintenant                                              | A3         |
| 8   | Lien entre l'enveloppe et `encryption_key_version` | Inclus dans le `CHECK` de `private_key_encrypted`.                                                                                                                                                                                             | Maintenant                                              | A7         |

Détail du point 5 :

| Invariant                                                                                                                                                                                            | Décision          | Contrainte                                                                                                                    |
| :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------- | :---------------------------------------------------------------------------------------------------------------------------- |
| Digests SHA-256 et HMAC : `sessions.token_hash`, `verification_tokens.token_hash`, `authorization_codes.code_hash`, `refresh_tokens.token_hash`, `client_secret_hash`, `previous_client_secret_hash` | Maintenant        | `CHECK (col ~ '^[0-9a-f]{64}$')`                                                                                              |
| `users.password_hash`                                                                                                                                                                                | Maintenant        | `CHECK (password_hash LIKE '$argon2id$v=19$%')`                                                                               |
| `signing_keys.private_key_encrypted`                                                                                                                                                                 | Maintenant        | Format de l'enveloppe `SEC-04` et égalité de sa version avec `encryption_key_version` (A7)                                    |
| `authorization_codes.code_challenge`                                                                                                                                                                 | Maintenant        | `CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$')`                                                                              |
| `target_email` réservé à `email_change`                                                                                                                                                              | Phase 2           | `CHECK ((type = 'email_change') = (target_email IS NOT NULL))`, avec `email_change`                                           |
| `sessions.amr` est un tableau                                                                                                                                                                        | Phase 2           | `CHECK (jsonb_typeof(amr) = 'array')`, avec la MFA                                                                            |
| `previous_client_secret_hash` réservé aux clients confidentiels et lié à `previous_secret_expires_at`                                                                                                | Phase 2           | À écrire avec la fenêtre de grâce de `FR-ADM-03`                                                                              |
| Longueurs (`name`, `description`, `logo_url`…)                                                                                                                                                       | Pas de contrainte | Les bornes sont dans `@authbase/contracts`, seul point d'entrée ; une longueur dépassée ne casse aucune garantie de sécurité. |
| `email = lower(email)`                                                                                                                                                                               | Pas de contrainte | L'unicité est déjà garantie par l'index sur `lower(email)`.                                                                   |
| Cohérence entre statut et dates de `signing_keys`                                                                                                                                                    | Pas en base       | Machine à états du service JWKS ([checklist](../security/security-review-checklist.md), V11).                                 |

Les contraintes retenues ont été essayées ensemble sur une base vierge portant la migration `0000`
de `e5df330` : elles acceptent les lignes construites avec les sorties réelles de `@authbase/crypto`
(hash Argon2id, digests de jetons, HMAC de secret client, `code_challenge`, JWK publics RSA et EC,
enveloppes) et refusent, une à une, chacune des valeurs du contexte. Après suppression du client, de
la session et de l'utilisateur, la ligne d'audit est inchangée. Le déclencheur de refus est
incompatible avec les clés étrangères actuelles (la suppression du client échoue), d'où l'ordre :
retirer les clés étrangères d'abord.

### 2. Cryptographie (`@authbase/crypto`)

| #   | Point                                            | Décision                                                                                                                                                                                                                                                                                                 | Quand                              | Amendement |
| :-- | :----------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------- | :--------- |
| 1   | Normalisation du mot de passe                    | NFKC, avant tout contrôle et avant le hachage. La politique (`checkPasswordPolicy`) porte sur la forme normalisée ; la forme est fixée par un test dans `@authbase/crypto` ; une chaîne mal formée est refusée à l'entrée. Changer de forme après la création de comptes invaliderait des mots de passe. | Maintenant                         | A1         |
| 2   | Paramètres RSA                                   | Exposant public 65537 uniquement ; module de 2048, 3072 ou 4096 bits exactement, 3072 à la génération.                                                                                                                                                                                                   | Maintenant                         | A2         |
| 3   | `public_jwk` non authentifié                     | Le service JWKS publie et utilise le JWK public dérivé de la clé privée déchiffrée, authentifiée par GCM et liée au `kid` par l'AAD. La colonne sert de cache et de témoin : en cas d'écart au chargement, la clé n'est pas publiée et une alerte est émise. Rien ne change dans `@authbase/crypto`.     | Phase 1, service JWKS              | A11        |
| 4   | Clé privée RSA dont un seul composant est altéré | Aucune vérification supplémentaire.                                                                                                                                                                                                                                                                      | —                                  | —          |
| 5   | Codes de récupération                            | Le JSON des digests SHA-256 est stocké dans une enveloppe `SEC-04`, AAD `mfa_recovery_codes:<id du facteur>`. La génération des codes ne change pas.                                                                                                                                                     | Phase 2, avant le premier stockage | A9         |
| 6   | AAD du secret TOTP                               | `mfa_totp:<id du facteur>` à la place de `mfa_totp:<userId>`.                                                                                                                                                                                                                                            | Phase 2, avant le premier stockage | A10        |
| 7   | Erreurs du pilote de base de données             | Jamais journalisées telles quelles ; seuls le code, la contrainte et la table le sont.                                                                                                                                                                                                                   | Phase 1, filtre d'erreurs          | A12        |

Décisions de la revue qui ne modifient pas la spécification, et leur destination :

| Constat                                                                                                            | Suite                                                                                                                           |
| :----------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------ |
| La garde de longueur du poivre ne s'applique pas à une chaîne                                                      | Correction demandée dans `@authbase/crypto` (PR #2) ; ligne C10 de la checklist.                                                |
| `constantTimeEqual('', '')` renvoie vrai                                                                           | À documenter dans `@authbase/crypto` (PR #2) ; l'appelant refuse une valeur vide avant toute comparaison (ligne C3).            |
| Canal temporel entre un hash à l'ancien coût Argon2 et le hash factice                                             | Phase 1 : re-hachage à la connexion réussie quand les paramètres stockés diffèrent de la configuration (ligne V1, menace I-01). |
| Argon2 occupe le pool de threads                                                                                   | Phase 1 : limite de débit avant tout hachage, file bornée de vérifications (menace D-01).                                       |
| Une session purgée alors qu'un refresh token vivant la référence détache ce jeton de sa révocation « par session » | Phase 1 : la purge ne supprime une session que si aucun refresh token non révoqué et non expiré ne la référence (ligne V15).    |

## Amendements à la spécification

Rédigés pour être appliqués tels quels à la version 1.1.0, dans cet ordre. Les numéros de section
sont ceux du document.

### A1 — Section 2.1, `FR-AUTH-02`

Ajouter à la fin de la description :

> Le mot de passe est normalisé en Unicode **NFKC** (NIST SP 800-63B) avant tout contrôle et avant le hachage ; aucune autre transformation n'est appliquée. La longueur se compte en points de code Unicode sur la forme normalisée. La liste des mots de passe compromis, l'interdiction de la partie locale de l'email et la comparaison avec le mot de passe courant s'appliquent à cette même forme. Une chaîne qui contient un substitut UTF-16 isolé est refusée avec `400 VALIDATION_ERROR`.

### A2 — Section 3.2, ligne `id_token`

Remplacer « défaut **`RS256`** (RSA-2048 min / 3072 rec.) » par :

> défaut **`RS256`** (module RSA de 2048, 3072 ou 4096 bits exactement, 3072 à la génération ; exposant public 65537 uniquement)

### A3 — Section 5.1, puce « Horodatage »

Remplacer la puce par :

> **Horodatage** : systématiquement `timestamptz(3)` (précision à la milliseconde) stocké en UTC (`defaultNow()`). La milliseconde est la précision de `Date` en JavaScript et de la clé de tri des curseurs de pagination ; une précision supérieure en base ferait sauter des lignes entre deux pages.

Dans toutes les tables de la section 5.2, lire `timestamptz(3)` pour `timestamptz`.

### A4 — Section 5.2, tables 1, 2, 3, 5 et 6, colonnes de hash

Ajouter en contrainte de chaque colonne :

> - `users.password_hash` : `CHECK (password_hash LIKE '$argon2id$v=19$%')`
> - `sessions.token_hash`, `verification_tokens.token_hash`, `authorization_codes.code_hash`, `refresh_tokens.token_hash` : `CHECK (<colonne> ~ '^[0-9a-f]{64}$')`
> - `authorization_codes.code_challenge` : `CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$')`

### A5 — Section 5.2, table 4 `oauth_clients`, et table 7 `consents`

> - `client_secret_hash` : « HMAC-SHA-256 poivré, hexadécimal minuscule ; `NULL` si `public` ; `CHECK (client_secret_hash ~ '^[0-9a-f]{64}$')` ». Même contrainte sur `previous_client_secret_hash`.
> - `redirect_uris` : `CHECK (cardinality(redirect_uris) >= 1)`, `CHECK (array_position(redirect_uris, NULL) IS NULL)`
> - `post_logout_redirect_uris` : `CHECK (array_position(post_logout_redirect_uris, NULL) IS NULL)`
> - `allowed_scopes` : remplacer `CHECK ('openid' = ANY(allowed_scopes))` par `CHECK (allowed_scopes @> ARRAY['openid'])`, et ajouter `CHECK (array_position(allowed_scopes, NULL) IS NULL)`
> - `grant_types` : `CHECK (grant_types <@ ARRAY['authorization_code','refresh_token'])`, `CHECK (array_position(grant_types, NULL) IS NULL)` ; `client_credentials` s'ajoute à la contrainte en P3.

Table 7, colonne `consents.scopes` : ajouter `CHECK (array_position(scopes, NULL) IS NULL)`.

### A6 — Section 5.2, table 6 `refresh_tokens`, colonne `revoked_reason`

Remplacer la note de la colonne par :

> `CHECK (revoked_reason IN ('logout', 'session_revoked', 'reuse_detected', 'code_reuse_detected', 'user_consent_revoked', 'password_reset', 'password_changed', 'admin_revoked', 'client_revoked'))`. `logout` : déconnexion (`FR-AUTH-09`, `/oauth/logout`). `session_revoked` : session révoquée depuis le compte (`FR-ACCT-02`). `reuse_detected` : réutilisation d'un refresh token déjà tourné. `code_reuse_detected` : deuxième présentation d'un code d'autorisation. `user_consent_revoked` : `FR-ACCT-03`. `password_reset` : `FR-AUTH-07`. `password_changed` : `FR-AUTH-08`. `admin_revoked` : action d'administration (`FR-ADM-04`, suspension). `client_revoked` : révocation par le client sur `/oauth/revoke`.

Ajouter aux contraintes de la table : `CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))`.

### A7 — Section 5.2, table 8 `signing_keys`

Remplacer la description des deux colonnes par :

> - `public_jwk` : « JWK public. `CHECK (jsonb_typeof(public_jwk) = 'object' AND public_jwk - ARRAY['kty','kid','alg','use','n','e','crv','x','y'] = '{}'::jsonb AND (public_jwk->>'kid') IS NOT DISTINCT FROM kid AND (public_jwk->>'alg') IS NOT DISTINCT FROM algorithm)`. Colonne non authentifiée : voir `SEC-09`. »
> - `private_key_encrypted` : « Enveloppe AES-256-GCM (`SEC-04`) du JWK privé. `CHECK (private_key_encrypted ~ '^v[1-9][0-9]*:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22}:[A-Za-z0-9_-]+$' AND split_part(private_key_encrypted, ':', 1) = 'v' || encryption_key_version)` »

`IS NOT DISTINCT FROM` est nécessaire : avec `=`, un membre absent donne `NULL` et la contrainte
passe.

### A8 — Section 5.2, table 9 `audit_logs`

Remplacer les quatre lignes d'identifiants par :

```markdown
| `actor_user_id` | `uuid` | NULL | `NULL` | Identifiant `users.id` de l'auteur. **Sans clé étrangère.** |
| `target_user_id` | `uuid` | NULL | `NULL` | Identifiant `users.id` du compte visé. **Sans clé étrangère.** |
| `client_id` | `text` | NULL | `NULL` | `client_id` public (`ab_cli_…`) d'un client enregistré au moment de l'événement, sinon `NULL`. **Sans clé étrangère.** |
| `session_id` | `uuid` | NULL | `NULL` | Identifiant `sessions.id`. **Sans clé étrangère.** |
```

Remplacer la dernière phrase du paragraphe « Index & gouvernance » par :

> Aucune clé étrangère ne part de `audit_logs` : une action référentielle réécrirait des entrées, y compris sous un rôle limité à `INSERT, SELECT`. Les identifiants d'un compte, d'un client ou d'une session supprimés restent dans le journal. À partir de la Phase 1, un déclencheur `BEFORE UPDATE OR DELETE` sur `audit_logs` lève une erreur. En production, le rôle applicatif **DOIT** ne posséder que `INSERT, SELECT` sur `audit_logs`.

### A9 — Section 6.1, `SEC-05` ; section 2.4, `FR-MFA-01` ; section 5.2, table 10

Dans `SEC-05`, après « HMAC-SHA-256 », ajouter « (hexadécimal minuscule, 64 caractères) ». Retirer
`recovery_codes` de la liste des jetons stockés en SHA-256 et ajouter :

> Les codes de récupération MFA (50 bits) ne résistent pas seuls à une attaque hors ligne : le JSON de leurs digests SHA-256 est stocké dans une enveloppe `SEC-04`, AAD `"mfa_recovery_codes:" + mfa_factors.id`.

Dans `FR-MFA-01`, remplacer « stockés hachés SHA-256 » par « stockés hachés SHA-256 dans une
enveloppe `SEC-04` ». Dans la table 10, remplacer la description de `secret_encrypted` par :

> Enveloppe AES-256-GCM du secret `totp`, ou du JSON des digests SHA-256 + `used_at` pour `recovery_codes`

### A10 — Section 6.1, `SEC-04`

Remplacer `"mfa_totp:" + userId` par `"mfa_totp:" + mfa_factors.id`.

### A11 — Section 6.1, `SEC-09`

Ajouter :

> (6) `signing_keys.public_jwk` n'est pas authentifié. Le service JWKS publie et utilise le JWK public dérivé de la clé privée déchiffrée, elle-même authentifiée par l'enveloppe et son AAD. Au chargement, il compare ce JWK à la colonne et vérifie que son `kid` est celui de la ligne ; en cas d'écart, la clé n'est pas publiée et une alerte est émise.

### A12 — Section 6.1, `SEC-14`

Ajouter :

> Une erreur du pilote de base de données n'est jamais journalisée telle quelle : son `message` et son champ `params` contiennent les valeurs liées à la requête, et `cause.detail` la ligne ou la clé en cause. Seuls `cause.code`, `cause.constraint` et `cause.table` sont journalisés.

## Conséquences

### Positives

- Une inversion de variables dans un service (jeton brut à la place du digest, JWK privé à la place
  de l'enveloppe ou du JWK public) est refusée par la base au lieu d'y rester en clair.
- Le journal d'audit garde l'identifiant d'un client, d'une session ou d'un compte supprimé, ce que
  `FR-ACCT-05` demande, et l'historique d'un client reste lisible sans jointure.
- La pagination par curseur ne saute plus de ligne.
- Le mot de passe haché est celui que la politique a jugé.

### Négatives et limites

- Les contraintes de format ne valident pas le contenu : 64 chiffres hexadécimaux quelconques
  passent pour un digest. Elles empêchent l'inversion, pas la falsification.
- `audit_logs` n'a plus d'intégrité référentielle : un identifiant peut y désigner une ligne qui
  n'existe plus, ce qui est voulu, ou qui n'a jamais existé, ce que seul le code d'écriture empêche.
  `client_id` ne reçoit que l'identifiant d'un client enregistré au moment de l'événement ; une
  valeur reçue qui ne correspond à aucun client n'est pas stockée.
- Le déclencheur de refus n'arrête pas le propriétaire de la table, qui peut le désactiver. Le rôle
  restreint en production reste nécessaire, et n'est pas vérifiable dans le dépôt tant qu'aucun rôle
  n'y est provisionné : c'est un point de déploiement.
- NFKC confond des caractères que certains utilisateurs distinguent (`ﬁ` et `fi`, chiffres de
  pleine chasse et chiffres ordinaires). C'est l'effet recherché ; l'entropie perdue est négligeable
  devant le minimum de 12 caractères.

### Sécurité et migration

- La migration `0000` est régénérée : elle n'a été appliquée nulle part, aucune donnée n'est à
  convertir. Chaque `CHECK` reçoit un test négatif, dont un avec `NULL` quand la colonne ou le
  tableau l'admet ([checklist](../security/security-review-checklist.md), B2).
- A9 et A10 sont à appliquer avant le premier stockage d'un facteur MFA (Phase 2). Après, ils
  demanderaient de rechiffrer chaque facteur.
- A1 fixe la forme de normalisation avant la création du premier compte. La changer ensuite
  invaliderait les mots de passe contenant un caractère de compatibilité.
- À faire dans `@authbase/contracts` (PR #4) : `checkPasswordPolicy` évalue toutes les règles sur la
  forme NFKC, et le schéma d'entrée du mot de passe refuse une chaîne mal formée. Le `clientId`
  public de l'audit et le curseur y sont déjà conformes à A8 et à A3.
- Le [modèle de menaces](../security/threat-model.md) est révisé en conséquence : S-01, T-07, T-09,
  I-01, I-03, I-05, I-10, D-01 et le risque résiduel H10. La
  [checklist](../security/security-review-checklist.md) reçoit les lignes C10, C11, V14, V15, les
  sections « Coutures entre packages » et « Déploiement », et le statut « reporté ».
- Ce qui n'a pas été vérifié : le schéma à travers une migration régénérée par `drizzle-kit` (les
  contraintes ont été essayées en SQL sur la migration de `e5df330`) ; PostgreSQL ailleurs qu'en
  version 16 ; les droits du rôle de production.
