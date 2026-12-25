# ADR-0003 — Durcissement du schéma et des invariants après la revue de la Phase 0

| Champ         | Valeur                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| :------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Statut        | Accepté par l'Architecte & Sécurité OIDC (spécification, section 10.2) ; aucune décision figée `DEC-01` à `DEC-04` n'est touchée. A26 touche le périmètre produit : décidé par Régis KIKI le 25 décembre 2026. A27 est l'amendement séparé de la course au changement de mot de passe : décidé par Régis KIKI le 25 décembre 2026. A28 avance l'alerte email du verrouillage en Phase 1 et ajoute le message générique de `/login` : décidé par Régis KIKI le 25 décembre 2026. A29 borne `SEC-08` aux clients web de la Phase 1 et A30 ajoute `SEC-16` avec liste de pairs TCP de confiance : décidés par Régis KIKI le 25 décembre 2026                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Date          | 25 décembre 2026                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Auteur        | Architecte & Sécurité OIDC                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Concerne      | `packages/db`, `packages/crypto`, `packages/contracts`, puis `apps/idp-api` en Phases 1 et 2                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Spécification | Amendements A1 à A12, à appliquer à la version 1.1.0 ; révision `MINOR` (ajout d'exigences), soit 1.2.0. Amendements A23 et A24 ([révision du 25 décembre 2026](#révision-du-25-décembre-2026--forme-de-public_jwk)), et A25 ([révision sur le coût Argon2](#révision-du-25-décembre-2026--coût-argon2-et-canal-temporel-de-la-connexion)), à appliquer à la version 1.2.0, soit 1.3.0. Amendement A26 ([révision sur le verrouillage](#révision-du-25-décembre-2026--verrouillage-et-énumération-par-login)), à appliquer à la version 1.3.0, soit 1.4.0. Amendement A27 ([révision sur la course au changement de mot de passe](#révision-du-25-décembre-2026--course-entre-connexion-et-changement-de-mot-de-passe)), à appliquer à la version 1.4.0, soit 1.5.0. Amendement A28 ([révision sur l'UX du verrouillage](#révision-du-25-décembre-2026--ux-du-verrouillage-en-phase-1)), à appliquer à la version 1.5.0, soit 1.6.0. Amendements A29 et A30 ([révision pré-Phase 1](#révision-du-25-décembre-2026--sec-08-et-sec-16-avant-la-phase-1)), à appliquer à la version 1.6.0, soit 1.7.0 avec A31 de l'ADR-0004 |
| Origine       | Revue de sécurité de `@authbase/crypto` (PR #2, tête `008c1c0`) et de `@authbase/db` (PR #3, tête `e5df330`) ; relecture de la PR #3 à `7bd7f04` et remarque de relecture sur la PR #5 pour les révisions ; décision de Régis KIKI sur le verrouillage pour A26 ; décision de Régis KIKI sur la course au changement de mot de passe pour A27 ; décision de Régis KIKI sur l'UX du verrouillage pour A28 ; décision de Régis KIKI sur `SEC-08` et `SEC-16` pour A29 et A30                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |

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

| #   | Point                                              | Décision                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Quand                                                   | Amendement                             |
| :-- | :------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------ | :------------------------------------- |
| 1   | `CHECK` sur `public_jwk`                           | La ligne est comparée au JWK public reconstruit à partir de ses propres colonnes : membres exacts de la famille de l'algorithme, tous des chaînes, constantes fixées, `kid` et algorithme de la ligne, format de `n`, `x` et `y`. La liste blanche de membres de A7, appliquée dans la 1.2.0, est remplacée : voir la [révision du 25 décembre 2026](#révision-du-25-décembre-2026--forme-de-public_jwk). Type de colonne fermé, structurellement compatible avec le JWK public de `@authbase/crypto`, sans dépendance entre les deux packages. | Maintenant                                              | A7, remplacé par A23 pour `public_jwk` |
| 2   | Éléments `NULL` dans les `text[]`                  | `CHECK (array_position(col, NULL) IS NULL)` sur `redirect_uris`, `post_logout_redirect_uris`, `allowed_scopes`, `grant_types`, `consents.scopes`.                                                                                                                                                                                                                                                                                                                                                                                               | Maintenant                                              | A5                                     |
| 3   | `audit_logs` en ajout seul                         | Aucune clé étrangère ne part de `audit_logs`. `client_id` devient `text` et porte le `client_id` public. Un déclencheur `BEFORE UPDATE OR DELETE` lève une erreur ; en production, le rôle applicatif n'a que `INSERT, SELECT` sur la table.                                                                                                                                                                                                                                                                                                    | Maintenant, puis Phase 1 pour le déclencheur et le rôle | A8                                     |
| 4   | Liste `revoked_reason`                             | `CHECK` confirmé, liste complétée par `session_revoked`, `password_changed`, `code_reuse_detected` ; contrainte de cohérence avec `revoked_at`. `account_closed` (`FR-ACCT-05`) s'ajoutera avec la fonctionnalité, par une migration additive.                                                                                                                                                                                                                                                                                                  | Maintenant                                              | A6                                     |
| 5   | Invariants écrits en prose                         | Partagé : voir le tableau suivant.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Selon la ligne                                          | A4, A5, A7                             |
| 6   | Trois écarts de la PR #3 à la section 5.2          | Confirmés tous les trois : `allowed_scopes @> ARRAY['openid']` à la place de `'openid' = ANY(allowed_scopes)` ; `CHECK` sur `grant_types` (sans lui, un flux déprécié peut être inscrit en base, menace E-11) ; `CHECK` sur `revoked_reason`.                                                                                                                                                                                                                                                                                                   | Maintenant                                              | A5, A6                                 |
| 7   | Précision des horodatages                          | `timestamptz(3)` sur toutes les colonnes d'horodatage. Changer la précision plus tard réécrirait toutes les tables.                                                                                                                                                                                                                                                                                                                                                                                                                             | Maintenant                                              | A3                                     |
| 8   | Lien entre l'enveloppe et `encryption_key_version` | Inclus dans le `CHECK` de `private_key_encrypted`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Maintenant                                              | A7                                     |

Détail du point 5 :

| Invariant                                                                                                                                                                                            | Décision          | Contrainte                                                                                                                                                                                                            |
| :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Digests SHA-256 et HMAC : `sessions.token_hash`, `verification_tokens.token_hash`, `authorization_codes.code_hash`, `refresh_tokens.token_hash`, `client_secret_hash`, `previous_client_secret_hash` | Maintenant        | `CHECK (col ~ '^[0-9a-f]{64}$')`                                                                                                                                                                                      |
| `users.password_hash`                                                                                                                                                                                | Maintenant        | `CHECK (password_hash LIKE '$argon2id$v=19$%')`                                                                                                                                                                       |
| `signing_keys.private_key_encrypted`                                                                                                                                                                 | Maintenant        | Format de l'enveloppe `SEC-04` et égalité de sa version avec `encryption_key_version` (A7)                                                                                                                            |
| `authorization_codes.code_challenge`                                                                                                                                                                 | Maintenant        | `CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$')`                                                                                                                                                                      |
| `target_email` réservé à `email_change`                                                                                                                                                              | Phase 2           | `CHECK ((type = 'email_change') = (target_email IS NOT NULL))`, avec `email_change`                                                                                                                                   |
| `sessions.amr` est un tableau                                                                                                                                                                        | Phase 2           | `CHECK (jsonb_typeof(amr) = 'array')`, avec la MFA                                                                                                                                                                    |
| `mfa_factors.secret_encrypted` et `mfa_factors.encryption_key_version`                                                                                                                               | Phase 2           | Format de l'enveloppe `SEC-04` et égalité de version, comme pour `private_key_encrypted`. À écrire avec la MFA, la table restant vide d'ici là : à `7bd7f04`, la colonne accepte un secret TOTP en clair (reproduit). |
| `previous_client_secret_hash` réservé aux clients confidentiels et lié à `previous_secret_expires_at`                                                                                                | Phase 2           | À écrire avec la fenêtre de grâce de `FR-ADM-03`                                                                                                                                                                      |
| Longueurs (`name`, `description`, `logo_url`…)                                                                                                                                                       | Pas de contrainte | Les bornes sont dans `@authbase/contracts`, seul point d'entrée ; une longueur dépassée ne casse aucune garantie de sécurité.                                                                                         |
| `email = lower(email)`                                                                                                                                                                               | Pas de contrainte | L'unicité est déjà garantie par l'index sur `lower(email)`.                                                                                                                                                           |
| Cohérence entre statut et dates de `signing_keys`                                                                                                                                                    | Pas en base       | Machine à états du service JWKS ([checklist](../security/security-review-checklist.md), V11).                                                                                                                         |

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

| Constat                                                                                                            | Suite                                                                                                                                                                                                                                                                                             |
| :----------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| La garde de longueur du poivre ne s'applique pas à une chaîne                                                      | Correction demandée dans `@authbase/crypto` (PR #2) ; ligne C10 de la checklist.                                                                                                                                                                                                                  |
| `constantTimeEqual('', '')` renvoie vrai                                                                           | À documenter dans `@authbase/crypto` (PR #2) ; l'appelant refuse une valeur vide avant toute comparaison (ligne C3).                                                                                                                                                                              |
| Canal temporel entre un hash à l'ancien coût Argon2 et le hash factice                                             | Modifie la spécification depuis la [révision du 25 décembre 2026](#révision-du-25-décembre-2026--coût-argon2-et-canal-temporel-de-la-connexion) : une vérification par coût en usage et re-hachage à la connexion réussie (A25, ligne V1, menace I-01). Le re-hachage seul ne ferme pas ce canal. |
| Argon2 occupe le pool de threads                                                                                   | Phase 1 : limite de débit avant tout hachage, file bornée de vérifications (menace D-01).                                                                                                                                                                                                         |
| Une session purgée alors qu'un refresh token vivant la référence détache ce jeton de sa révocation « par session » | Phase 1 : la purge ne supprime une session que si aucun refresh token non révoqué et non expiré ne la référence (ligne V15).                                                                                                                                                                      |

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

**Remplacé par A23 pour `public_jwk`.** Le texte ci-dessus est celui qui a été appliqué dans la
version 1.2.0 ; il reste ici pour que le journal des révisions puisse citer ce qui change. La
contrainte de `private_key_encrypted` n'est pas modifiée.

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

## Révision du 25 décembre 2026 — forme de `public_jwk`

Écrite après l'application des amendements A1 à A12 dans la version 1.2.0 et après la livraison des
six conditions de la revue sur la PR #3 (tête `7bd7f04`). Elle remplace la contrainte de
`public_jwk` de A7 sans réécrire A7 : les amendements portent les numéros A23 et A24.

### Constat

La contrainte de A7 ne regarde que le nom des membres de premier niveau, le `kid` et l'`alg`. Le
code de la PR #3 l'applique à l'identique : le défaut est dans le texte de cet ADR et de la
spécification, pas dans l'implémentation. Sur la migration `0000` de `7bd7f04`, PostgreSQL 16.16,
dans la table `signing_keys` réelle, 94 des 139 lignes hostiles essayées sont acceptées, dont
(reproduit) :

| Valeur acceptée par A7                                                                                    | Ce qui manque à A7                       |
| :-------------------------------------------------------------------------------------------------------- | :--------------------------------------- |
| Un objet portant `d` et `p` placé sous `n`                                                                | Type JSON des membres                    |
| Un JWK réduit à `kid` et `alg`                                                                            | Membres obligatoires                     |
| Un JWK EC sur une ligne `RS256` ; un JWK RSA portant en plus `x`                                          | Famille de membres liée à l'algorithme   |
| `kid` en tableau, nombre ou booléen dont le texte égale le `kid` de la ligne                              | Type JSON de `kid` (`->>` rend du texte) |
| `use: "enc"`, `crv: "P-384"`, `kty: "oct"`, `e: "AQ"` (exposant 1)                                        | Valeur des constantes                    |
| `x` numérique, `n: null`, `e: 65537` en nombre                                                            | Type JSON des membres                    |
| Dans `n` : une chaîne vide, un module de 1024 bits, un JWK privé sérialisé, une enveloppe `SEC-04`, 1 Mio | Format et longueur de `n`, `x`, `y`      |

Les lignes que A7 refusait (membre privé de premier niveau, chaîne JSON, tableau, `kid` ou `alg`
d'une autre ligne) restent refusées par les trois formes étudiées ci-dessous.

### Options étudiées

Les quatre formes ont été essayées sur le même jeu de 150 lignes : 5 valeurs réelles de
`@authbase/crypto` (`add2006`) à accepter, 139 valeurs hostiles à refuser avec `23514`, 6 valeurs
qu'aucune contrainte de forme ne peut refuser. Chaque forme est essayée seule, dans une table sans
`signing_keys_algorithm_check` : deux des 96 lignes que A7 y accepte portent un algorithme hors
liste, que la table réelle refuse par cette autre contrainte, d'où 94 dans le constat.

| Forme                                                                                   | Valeurs réelles acceptées | Valeurs hostiles acceptées | Expression immuable | Raison de l'écarter                                                                                                                                                                                                                                                                                        |
| :-------------------------------------------------------------------------------------- | :------------------------ | :------------------------- | :------------------ | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A7, liste blanche de membres                                                            | 5 sur 5                   | 96 sur 139                 | Oui                 | Voir le constat.                                                                                                                                                                                                                                                                                           |
| `CASE` par algorithme sur les membres et leur type (agent Data & Infra, non poussée)    | 5 sur 5                   | 35 sur 139                 | Oui                 | `n`, `e`, `x` et `y` restent des chaînes quelconques : exposant 1 ou 3, module de 1024 bits, chaîne vide, JWK privé sérialisé, 1 Mio. Le refus d'un scalaire JSON en `23514` plutôt qu'en `22023` (`cannot delete from scalar`) dépend de l'ordre d'évaluation d'un `AND`, que PostgreSQL ne garantit pas. |
| Reconstruction avec `jsonb_build_object` (correctif de Bugbot, `cad98b2`, non fusionné) | 5 sur 5                   | 35 sur 139                 | Non                 | Mêmes 35 valeurs. `jsonb_build_object` est `STABLE` : PostgreSQL refuse l'expression comme expression d'index (`42P17`), alors que les 36 `CHECK` de `7bd7f04` y sont acceptés.                                                                                                                            |
| Reconstruction avec `jsonb_object(text[])`, constantes et formats (retenue, A23)        | 5 sur 5                   | 0 sur 139                  | Oui                 | —                                                                                                                                                                                                                                                                                                          |

Les deux formes écartées ferment le défaut signalé : elles refusent les huit valeurs relevées par
l'agent Data & Infra. Elles sont écartées parce que A23 ferme davantage pour le même coût, et non
parce qu'elles seraient fausses.

Sur la fonction `STABLE` déjà présente : `'v' || encryption_key_version` passe par `textanycat`,
`STABLE` au catalogue. C'est une fonction SQL que le planificateur remplace par son corps
(`$1 || $2::text`, sortie d'un `integer`, immuable) : l'expression est acceptée comme expression
d'index, avec ou sans `::text` (reproduit). La contrainte de `private_key_encrypted` n'est pas
modifiée.

### Décision

A7 est remplacé pour `public_jwk`. La contrainte compare la colonne au JWK reconstruit à partir des
colonnes de la ligne et des seuls membres qui varient d'une clé à l'autre.

- **Égalité avec un objet reconstruit.** `jsonb_object(text[])` ne produit que des chaînes : un
  membre en trop, un membre manquant, un membre qui n'est pas une chaîne JSON ou une constante
  différente rendent les deux objets inégaux. `kid` vient de la colonne `kid`, `alg` de la branche
  du `CASE`, donc de la colonne `algorithm`.
- **`IS TRUE`.** Un `CHECK` passe quand son expression vaut `NULL`. Avec `n: null`, l'objet
  reconstruit porte lui aussi `null`, l'égalité est vraie et le contrôle de format vaut `NULL` :
  sans `IS TRUE`, la ligne passe (reproduit).
- **`ELSE false`.** Un algorithme ajouté à `signing_keys_algorithm_check` sans sa branche est
  refusé au lieu de n'être soumis à aucun contrôle.
- **Aucun opérateur qui lève une erreur.** `->>` rend `NULL` sur un scalaire ou un tableau : une
  valeur qui n'est pas un objet est refusée avec `23514` quel que soit l'ordre d'évaluation.
- **Formats.** `e` vaut `AQAB` (65537) ; `n` est en base64url sans remplissage et compte 342, 512
  ou 683 caractères, soit 2048, 3072 ou 4096 bits (A2) ; `x` et `y` comptent 43 caractères (P-256).
  La longueur de `n` est testée par `length()` : PostgreSQL limite à 255 la borne d'un
  quantificateur d'expression régulière, `{342}` lève `2201B` (reproduit).
- **Fonctions immuables seulement.** Voir A24.

Le type TypeScript de la colonne (`RsaPublicJwk | EcPublicJwk`, membres privés en `never`) n'est pas
modifié.

### A23 — Section 5.2, table 8 `signing_keys`, colonne `public_jwk`

Remplacer le contenu de la cellule « Contraintes / Notes » de la ligne `public_jwk` par :

> JWK public, exactement celui que `@authbase/crypto` produit pour l'algorithme de la ligne. `CHECK ((CASE algorithm WHEN 'RS256' THEN public_jwk = jsonb_object(ARRAY['kty', 'RSA', 'kid', kid, 'alg', 'RS256', 'use', 'sig', 'n', public_jwk->>'n', 'e', 'AQAB']) AND (public_jwk->>'n') ~ '^[A-Za-z0-9_-]+$' AND length(public_jwk->>'n') IN (342, 512, 683) WHEN 'ES256' THEN public_jwk = jsonb_object(ARRAY['kty', 'EC', 'kid', kid, 'alg', 'ES256', 'use', 'sig', 'crv', 'P-256', 'x', public_jwk->>'x', 'y', public_jwk->>'y']) AND (public_jwk->>'x') ~ '^[A-Za-z0-9_-]{43}$' AND (public_jwk->>'y') ~ '^[A-Za-z0-9_-]{43}$' ELSE false END) IS TRUE)`. La colonne est comparée au JWK reconstruit à partir de la ligne : un membre en trop, manquant, qui n'est pas une chaîne JSON ou qui diffère de la constante attendue la fait refuser. `IS TRUE` : un `CHECK` passe sur `NULL`, ce que produirait un membre `null`. `ELSE false` : un algorithme ajouté sans sa branche est refusé. Contrôle de forme et non d'authenticité : une clé publique valide substituée, ou un scalaire privé de même longueur placé dans `n`, `x` ou `y`, le satisfont. Colonne non authentifiée : voir `SEC-09` (6).

Le nom de la contrainte reste `signing_keys_public_jwk_check`. Écrite sur plusieurs lignes, la même
expression :

```sql
CONSTRAINT signing_keys_public_jwk_check CHECK ((
  CASE algorithm
    WHEN 'RS256' THEN
      public_jwk = jsonb_object(ARRAY[
        'kty', 'RSA', 'kid', kid, 'alg', 'RS256', 'use', 'sig',
        'n', public_jwk->>'n', 'e', 'AQAB'])
      AND (public_jwk->>'n') ~ '^[A-Za-z0-9_-]+$'
      AND length(public_jwk->>'n') IN (342, 512, 683)
    WHEN 'ES256' THEN
      public_jwk = jsonb_object(ARRAY[
        'kty', 'EC', 'kid', kid, 'alg', 'ES256', 'use', 'sig', 'crv', 'P-256',
        'x', public_jwk->>'x', 'y', public_jwk->>'y'])
      AND (public_jwk->>'x') ~ '^[A-Za-z0-9_-]{43}$'
      AND (public_jwk->>'y') ~ '^[A-Za-z0-9_-]{43}$'
    ELSE false
  END) IS TRUE)
```

### A24 — Section 5.1, conventions

Ajouter une puce :

> **Contraintes `CHECK`** : l'expression d'un `CHECK` est immuable. PostgreSQL le suppose sans le vérifier ; un test d'intégration le vérifie en créant, dans une transaction annulée, un index sur l'expression de chaque `CHECK` du schéma, ce que PostgreSQL refuse (`42P17`) dès qu'une fonction appelée n'est pas `IMMUTABLE` après simplification. Sont ainsi exclus `now()`, `jsonb_build_object` et `to_jsonb`.

### Tests que l'implémentation doit avoir

Chaque refus porte sur une ligne valide par ailleurs, et vérifie le code `23514` et le nom
`signing_keys_public_jwk_check`. « Chaque » signifie un test par valeur.

| #   | Cas                                                                                                                                                                                                                                                                                                  |
| :-- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| N1  | Acceptés : les JWK publics de `generateSigningKey` en RS256 de 2048, 3072 et 4096 bits et en ES256 ; les mêmes, membres dans un autre ordre.                                                                                                                                                         |
| N2  | Document qui n'est pas un objet : chaîne JSON contenant le JWK privé, tableau contenant le JWK privé, `null` JSON, nombre, booléen ; objet vide.                                                                                                                                                     |
| N3  | Membre en trop, chacun : `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` ; `x` sur un JWK RSA, `n` et `e` sur un JWK EC ; `key_ops`, `x5c`, un nom vide, `D` ; JWK privé complet, RSA et EC.                                                                                                             |
| N4  | Membre manquant, chacun : `kty`, `kid`, `alg`, `use`, `n`, `e` pour RSA ; `kty`, `kid`, `alg`, `use`, `crv`, `x`, `y` pour EC.                                                                                                                                                                       |
| N5  | Pour chaque membre de chaque famille : `null` JSON, tableau contenant la bonne valeur, objet. En plus : `e: 65537` et `x` en nombre, `y` en nombre de 43 chiffres, `n: true`, `kid` en nombre et en booléen dont le texte égale le `kid` de la ligne, `kid` en tableau dont le texte égale le `kid`. |
| N6  | Constantes : `kty` de l'autre famille, `oct`, `rsa` ; `use` valant `enc` ou vide ; `crv` valant `P-384`, `secp256k1`, `p-256` ; `e` valant `AQ`, `Aw`, vide, `AQAB==` ; `alg` valant `PS256` ou `none` sur une ligne `RS256` ; `kid` d'une autre ligne, `kid` suivi d'une espace.                    |
| N7  | Famille contre algorithme : JWK EC sur une ligne `RS256`, avec `alg` `ES256` puis `RS256` ; JWK RSA sur une ligne `ES256`, avec `alg` `RS256` puis `ES256`.                                                                                                                                          |
| N8  | `n` : vide ; 341, 343, 511, 513, 682, 684, 171 et 256 caractères ; `+` et `/` ; `=` final ; saut de ligne avant, après, et au milieu ; un caractère non ASCII dans 342 caractères ; JWK privé sérialisé ; en-tête PEM ; enveloppe `SEC-04` ; 1 Mio.                                                  |
| N9  | `x`, puis `y`, chacun : vide ; 42, 44 et 64 caractères ; un caractère de base64 standard ; saut de ligne final.                                                                                                                                                                                      |
| N10 | Branche `ELSE false` : dans une transaction annulée qui retire `signing_keys_algorithm_check`, une ligne d'algorithme `PS256` portant un JWK RSA cohérent est refusée par `signing_keys_public_jwk_check`.                                                                                           |
| N11 | A24 : chaque `CHECK` du schéma est accepté comme expression d'index.                                                                                                                                                                                                                                 |

Mutations que ces tests doivent tuer, essayées sur l'expression de A23 (53 mutations, 51 tuées par
le jeu ci-dessus) : `IS TRUE` retiré ou remplacé par `IS NOT FALSE` ; `=` remplacé par `@>` ou `<@` dans
chaque branche ; chaque constante (`kty`, `alg`, `use`, `crv`, `e`) et `kid` pris dans le document
au lieu de la ligne ; un membre retiré du modèle ; retrait ou affaiblissement de chaque contrôle de
format (ancres, alphabet, chacune des trois longueurs, longueur ajoutée, intervalle à la place de la
liste, `{43}` en `{42}`, `{44}`, `{43,}`, `{1,43}`, `{0,43}`) ; branches échangées ; branche `ES256`
retirée ; `ELSE true`. Deux mutations sont équivalentes et ne peuvent pas être tuées :
`octet_length` à la place de `length` (l'alphabet est ASCII) et `ELSE NULL` (absorbé par
`IS TRUE`).

### Ce que la contrainte ne garantit pas

La contrainte empêche une inversion de variables dans un service (JWK privé, enveloppe, PEM ou clé
d'un autre algorithme écrits dans la colonne). Elle n'authentifie pas la colonne. Restent acceptés
(reproduit pour les cinq premières lignes) :

| Valeur acceptée                                                                                                                              | Pourquoi aucune contrainte de forme ne la voit                                           |
| :------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------- |
| La clé publique valide d'une autre paire de clés, sous le `kid` de la ligne                                                                  | Rien dans la ligne ne la distingue de la bonne : la base ne déchiffre pas la clé privée. |
| L'exposant privé `d` d'une clé RSA dans `n` ; un facteur premier d'une clé de 4096 bits dans le `n` d'une clé de 2048 bits                   | Même alphabet et même longueur qu'un module.                                             |
| Le scalaire privé `d` d'une clé EC dans `x`                                                                                                  | 43 caractères de base64url, comme une coordonnée.                                        |
| `x` et `y` qui ne sont pas un point de P-256                                                                                                 | L'appartenance à la courbe ne s'exprime pas en SQL.                                      |
| Un module pair, nul, ou encodé avec un octet nul de tête                                                                                     | Idem pour la validité arithmétique et l'encodage canonique.                              |
| Une valeur écrite par qui peut retirer la contrainte (propriétaire de la table) ; un `kid` qui ne suit pas `ab_k_<YYYYMMDD>_<12 caractères>` | Hors de portée d'un `CHECK` de cette colonne.                                            |

La défense est `SEC-09` (6), inchangée : le service JWKS publie et utilise le JWK public dérivé de
la clé privée déchiffrée, authentifiée par l'enveloppe et liée au `kid` par l'AAD ; il compare ce
JWK à la colonne au chargement et ne publie pas la clé en cas d'écart. Une revue qui lit
`signing_keys_public_jwk_check` comme une preuve que la colonne est intègre se trompe : la ligne
V11 de la [checklist](../security/security-review-checklist.md) reste exigible quelle que soit la
contrainte. Une ligne refusée apparaît en entier, JWK compris, dans le champ `detail` de l'erreur
du pilote : A12 s'applique.

### Vérifications

Exécuté, sur PostgreSQL 16.16 :

- les 150 lignes du jeu contre les quatre formes, dans une table par forme, puis contre la table
  `signing_keys` de la migration de `7bd7f04` et contre celle d'un arbre local portant A23 ;
- A23 écrit dans le schéma Drizzle d'un arbre local de `7bd7f04`, migration `0000` régénérée par
  `drizzle-kit` : `typecheck`, `lint`, 91 tests unitaires et 356 tests d'intégration passent sans
  autre modification ;
- les 53 mutations de l'expression ;
- l'immuabilité des 36 `CHECK` de `7bd7f04` et des quatre formes ;
- une sauvegarde `pg_dump` de la base portant A23 et quatre clés réelles, restaurée dans une base
  vierge : contrainte identique, quatre lignes.

Non vérifié : PostgreSQL ailleurs qu'en version 16 ; le service JWKS, qui n'existe pas encore ;
l'effet de la contrainte sur une clé d'un algorithme futur, qui demandera une migration des deux
contraintes.

## Révision du 25 décembre 2026 — coût Argon2 et canal temporel de la connexion

Écrite après les remarques de relecture sur la PR #5. Elle corrige la ligne « Canal temporel » du
tableau des décisions de la section 2, la ligne V1 de la checklist et la menace I-01, qui
présentaient le re-hachage à la connexion réussie comme la fermeture de ce canal.

### Constat

Le re-hachage ne s'exécute qu'à une connexion réussie. Tant que le titulaire d'un compte ne s'est
pas reconnecté, son hash garde le coût mémoire en vigueur à sa création. Une tentative échouée sur
ce compte dure le temps d'une vérification à ce coût ; une tentative sur un email inconnu dure le
temps d'une vérification du hash factice, au coût configuré. Juste après un changement de
`ARGON2_MEMORY_COST_KIB`, tous les comptes existants sont dans ce cas.

Mesuré avec `@authbase/crypto` (`add2006`), médiane de 41 vérifications d'un mot de passe faux, sur
la machine de revue :

| Coût mémoire du hash | Durée d'une vérification |
| :------------------- | :----------------------- |
| 19 456 Kio           | 11 ms                    |
| 32 768 Kio           | 21 ms                    |
| 65 536 Kio           | 44 ms                    |
| 131 072 Kio          | 103 ms                   |
| 262 144 Kio          | 269 ms                   |

Entre un compte resté à 19 456 Kio et un email inconnu, coût configuré à 65 536 Kio, l'écart est de
33 à 40 ms selon la série de mesures, pour une dispersion de l'ordre de 4 ms entre deux mesures de
la même opération. Une ou deux requêtes suffisent à le lire, sans verrouiller le compte ni émettre
d'autre événement qu'un échec de connexion.

### Options étudiées

| Option                                                                                            | Ce qu'elle ferme                                                  | Ce qu'elle coûte                                                                                                                                                                                                                                                        |
| :------------------------------------------------------------------------------------------------ | :---------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Re-hachage à la connexion réussie, seul (état antérieur)                                          | Rien pour un compte dont le titulaire ne se reconnecte pas        | Rien                                                                                                                                                                                                                                                                    |
| Risque résiduel accepté et borné                                                                  | Rien ; le canal est écrit dans les hypothèses                     | Rien à l'exécution. Relever le coût, ce qui est souhaitable, rend tous les comptes énumérables en silence jusqu'à leur prochaine connexion                                                                                                                              |
| Durée plancher des réponses en échec                                                              | L'écart, tant que l'attente et le calcul restent sous le plancher | Aucun calcul de plus. Ne tient plus quand la file Argon2 est chargée, ce qu'un attaquant provoque (D-01) ; la propriété ne se vérifie que par une mesure de durée                                                                                                       |
| Conversion en une fois des anciens hash (hash, au nouveau coût, du hash)                          | Le canal, dès la conversion                                       | Un second format de hash stocké, une contrainte `CHECK` et une vérification à deux étages dans `@authbase/crypto`, qui restent tant qu'un compte converti ne s'est pas reconnecté                                                                                       |
| Une vérification par coût présent dans `users.password_hash`, lu au démarrage                     | Le canal, sans intervention de l'exploitant                       | La somme des coûts. Le travail de toute tentative dépend alors des données : un seul hash inattendu, écrit par une instance mal configurée ou par qui écrit dans la table, alourdit toutes les connexions, emails inconnus compris, et rien ne borne le nombre de coûts |
| Une vérification par coût en usage, les coûts en usage étant fixés par la configuration (retenue) | Le canal, pour tout compte dont le coût est déclaré               | La somme des coûts en usage, quatre au plus. Rien quand un seul coût est en usage, ce qui est l'état normal. L'exploitant déclare l'ancien coût quand il en change                                                                                                      |

### Décision

Une vérification par coût en usage, complétée par le re-hachage à la connexion réussie, qui seul
fait disparaître un ancien coût. C'est le principe de la correction proposée en relecture ; la
décision fixe d'où vient l'ensemble des coûts, sa borne, l'ordre, ce qui arrive à un hash hors de
cet ensemble, et ce qui se teste.

- **Coûts en usage** : le coût configuré (`ARGON2_MEMORY_COST_KIB`) et les coûts déclarés dans une
  nouvelle variable, `ARGON2_OTHER_MEMORY_COSTS_KIB` : trois au plus, chacun dans la plage de
  `SEC-03`. Y figurent les anciens coûts que portent encore des hash stockés et, pendant un
  changement, le coût à venir. L'ensemble ne dépend que de la configuration : aucune valeur stockée ne l'agrandit. Le
  service calcule un hash factice par coût en usage, au démarrage.
- **Suite** : une vérification par coût en usage, dans l'ordre croissant, l'une après l'autre et
  jusqu'à la dernière quel que soit le résultat des précédentes. Le hash du compte est vérifié à
  son propre coût, le hash factice aux autres ; sans compte, le hash factice à chaque coût.
  L'existence du compte, le résultat et le statut ne sont évalués qu'après la dernière
  vérification de la tentative.
- **Vérifications successives, pas simultanées** : le pic de mémoire reste celui du coût le plus
  élevé, et chaque vérification passe par la file bornée de D-01.
- **Hash dont le coût n'est pas en usage** (l'exploitant a changé le coût sans déclarer l'ancien,
  ou une instance mal configurée a écrit ce hash) : la suite s'exécute avec les hash factices, puis
  le hash est vérifié à son propre coût, quel que soit le statut du compte ; le statut n'est
  évalué qu'après cette vérification. Le titulaire peut se connecter, et son hash est alors
  recalculé ; d'ici là, ce compte, et lui seul, reste distinguable par la durée. Le service le
  signale : au démarrage, il compte les hash stockés par coût et journalise un avertissement pour
  chaque coût qui n'est pas en usage.
- **Hash hors des paramètres de `SEC-03`** (ligne altérée) : jamais vérifié. La suite s'exécute
  avec les hash factices, la tentative échoue comme les autres, une alerte est émise.
- **Compte verrouillé** : dans A25, inchangé, `423` sans aucune vérification (`FR-AUTH-05`). C'est
  une limite, traitée plus bas et fermée depuis par A26 : la suite s'exécute aussi pendant le
  verrouillage, et la réponse est `401`
  ([révision sur le verrouillage](#révision-du-25-décembre-2026--verrouillage-et-énumération-par-login)).

Pourquoi la configuration plutôt que la lecture de la table : le travail d'une tentative qui ne
vise pas un compte donné ne doit dépendre d'aucune ligne. Avec des coûts lus dans
`users.password_hash`, un seul hash à 262 144 Kio multiplierait par sept le travail de chaque
connexion au coût par défaut, et chaque coût distinct en ajouterait un. Avec des coûts déclarés, un
hash inattendu ne pèse que sur les tentatives qui visent son compte, que les limites par IP et par
email bornent. Le prix est un geste de l'exploitant : s'il l'oublie, le canal reste ouvert pour les
comptes à l'ancien coût, comme avant cette révision, et le service le dit à chaque démarrage.

Changer le coût de A vers B se fait en deux déploiements, pour que toutes les instances aient à
tout moment les mêmes coûts en usage :

1. déclarer B dans `ARGON2_OTHER_MEMORY_COSTS_KIB`, le coût configuré restant A ;
2. configurer B et déclarer A à sa place.

A se retire de la déclaration quand le décompte du démarrage ne montre plus aucun hash à ce coût.
Une valeur déclarée ne se retire donc que si aucun hash ne la porte **et** si elle n'est pas le
coût à venir d'un changement en cours.

Le coût de la décision, calculé à partir des durées mesurées :

| Coût configuré | Autre coût en usage | Travail Argon2id par tentative  |
| :------------- | :------------------ | :------------------------------ |
| 65 536 Kio     | aucun               | Inchangé                        |
| 65 536 Kio     | 19 456 Kio          | + 26 % (55 ms au lieu de 44 ms) |
| 131 072 Kio    | 65 536 Kio          | + 42 %                          |
| 19 456 Kio     | 65 536 Kio          | × 4,9 (55 ms au lieu de 11 ms)  |
| 19 456 Kio     | 262 144 Kio         | × 25                            |

Relever le coût est donc bon marché. L'abaisser ne réduit le travail de la connexion que lorsque
l'ancien coût est retiré de la déclaration : c'est déjà vrai, sans cette décision, de toute
tentative sur un compte resté à l'ancien coût ; la décision l'étend aux tentatives sur les autres
emails, et en laisse la durée à l'exploitant. Les limites de débit de la section 6.3 s'appliquent
avant tout hachage et bornent ce travail par adresse IP. Un changement de coût dans un
environnement qui détient des comptes devient une opération consignée (checklist, L4).

Sur la suite construite avec les fonctions que `@authbase/crypto` exporte aujourd'hui
(`createDummyPasswordHash`, `verifyPassword`, `passwordHashNeedsRehash`), coûts en usage 19 456 et
65 536 Kio : la suite d'opérations est la même dans les cinq cas essayés (email inconnu, mot de
passe faux ou juste sur un compte à chaque coût), et l'écart entre les trois cas d'échec passe de
40 ms à 1 ms, sous la dispersion de la mesure. Un hash à 131 072 Kio, coût qui n'est pas en usage,
ajoute sa propre vérification aux tentatives sur son compte et ne change rien à celles sur un
email inconnu. `@authbase/crypto` refuse de calculer un hash factice hors de la plage de `SEC-03`
et de vérifier un hash réécrit avec `m=4194304` ou `m=8` (`INVALID_PASSWORD_HASH`, sans calcul).

L'amendement ne touche aucune décision figée `DEC-01` à `DEC-04` ni le périmètre produit : aucune
réponse et aucun écran ne changent. Il ajoute une variable d'environnement facultative.

### A25 — Section 6.1, `SEC-03` et `SEC-13` ; section 2.1, `FR-AUTH-04` ; section 9.1

Dans `SEC-03`, remplacer la phrase « Exécution obligatoire d'un `verify` sur hash factice lors d'un
login sur email inconnu. » par :

> **Coûts en usage** : le `memoryCost` configuré et ceux de `ARGON2_OTHER_MEMORY_COSTS_KIB` ; ils ne dépendent que de la configuration. Un hash factice est calculé par coût en usage, au démarrage. Toute tentative de connexion qui n'est pas arrêtée par une limite de débit ou par un verrouillage exécute une vérification Argon2id par coût en usage, dans l'ordre croissant, l'une après l'autre et jusqu'à la dernière : celle du hash du compte à son propre coût, celle du hash factice aux autres coûts ; sans compte, celle du hash factice à chaque coût. Un hash stocké dont le coût n'est pas en usage est vérifié à son propre coût après cette suite, quel que soit le statut du compte ; au démarrage, le service compte les hash stockés par coût et journalise un avertissement pour chaque coût qui n'est pas en usage. Un hash stocké hors des paramètres ci-dessus n'est jamais vérifié : la suite s'exécute avec les hash factices, la tentative échoue et une alerte est émise. L'existence du compte, le résultat et le statut ne sont évalués qu'après la dernière vérification de la tentative. À la connexion réussie, un hash dont le coût diffère du coût configuré est recalculé au coût configuré.

A26 modifie trois passages de ce texte, et la phrase de `FR-AUTH-04` qui suit, pour le compte
verrouillé.

Dans `FR-AUTH-04`, remplacer « vérifie le hash Argon2id. Si l'utilisateur n'existe pas, exécute une
vérification Argon2id sur un hash factice pré-calculé. » par :

> exécute la suite de vérifications Argon2id de `SEC-03`, la même que le compte existe ou non et quel que soit son statut.

et, dans la même cellule, après « remet `failed_login_attempts = 0` et `locked_until = NULL` »,
ajouter :

> et recalcule le hash au coût configuré s'il en diffère (`SEC-03`)

Dans `SEC-13`, remplacer « Temps de réponse harmonisé (Argon2id factice) et réponses génériques
identiques sur » par :

> Même suite d'opérations Argon2id (`SEC-03` pour la connexion, hash factice pour l'inscription) et réponses génériques identiques sur

Dans la section 9.1, tableau A (`apps/idp-api`), ajouter après la ligne `ARGON2_MEMORY_COST_KIB` :

```markdown
| `ARGON2_OTHER_MEMORY_COSTS_KIB` | Liste d'entiers séparés par des virgules (`19456..262144` chacun), 3 au plus, sans doublon, aucun égal à `ARGON2_MEMORY_COST_KIB` | Non | _(vide)_ | Coûts mémoire, autres que le coût configuré, pour lesquels la connexion exécute aussi une vérification (`SEC-03`) : ceux que portent encore des hash stockés après un changement de `ARGON2_MEMORY_COST_KIB` et, pendant un changement, le coût à venir, déclaré avant d'être configuré. Une valeur ne se retire que si aucun hash stocké ne la porte et si elle n'est pas le coût à venir. |
```

### Tests que l'implémentation doit avoir

La propriété se vérifie sur la suite d'opérations, observée par un vérificateur injecté ou espionné,
et non sur une durée.

| #   | Test                                                                                                                                                                                                                                                                                                                                                                                                            |
| :-- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V1a | Deux coûts en usage : la suite des vérifications (nombre, coûts, ordre) est la même pour un email inconnu, un mot de passe faux sur un compte à chaque coût, un mot de passe juste, un compte `suspended` et un compte `deleted`                                                                                                                                                                                |
| V1b | Un seul coût en usage : une vérification et une seule par tentative                                                                                                                                                                                                                                                                                                                                             |
| V1c | Les vérifications qui suivent celle du compte s'exécutent que le mot de passe soit juste ou faux                                                                                                                                                                                                                                                                                                                |
| V1d | Hash dont le coût n'est pas en usage : la suite complète, puis sa vérification, pour un mot de passe faux, un mot de passe juste, un compte `suspended` et un compte `deleted` ; la connexion réussit avec le bon mot de passe sur un compte actif ; une tentative sur un email inconnu garde la suite d'origine ; le démarrage journalise l'avertissement, avec le nombre de hash par coût et sans aucun email |
| V1e | Une connexion réussie sur un compte à un coût déclaré réécrit le hash au coût configuré                                                                                                                                                                                                                                                                                                                         |
| V1f | Compte verrouillé : la même suite que V1a, avec un mot de passe faux comme avec le bon (A26 ; le V1f de A25 demandait « `423` et aucune vérification »)                                                                                                                                                                                                                                                         |
| V1g | Hash hors des paramètres de `SEC-03` (`m` hors plage, autre variante) : la suite s'exécute avec les hash factices, la réponse est celle d'un échec ordinaire, une alerte est émise                                                                                                                                                                                                                              |
| V1h | Configuration refusée au démarrage : valeur hors plage, doublon, valeur égale au coût configuré, quatre valeurs                                                                                                                                                                                                                                                                                                 |

### Ce que la décision ne ferme pas

| Limite                                                                                                                                                                                                                                                                                                          | Nature                                                                                                                                                                                                                 |
| :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Le verrouillage répond `423` pour un compte existant seulement (`FR-AUTH-05`) : au plus six tentatives sur un email disent s'il a un compte                                                                                                                                                                     | Écrit dans la spécification 1.3.0, indépendant du coût Argon2. Fermé depuis par A26, sur décision de Régis KIKI : [révision sur le verrouillage](#révision-du-25-décembre-2026--verrouillage-et-énumération-par-login) |
| Un compte dont le coût n'est pas déclaré reste distinguable par la durée jusqu'à sa prochaine connexion réussie                                                                                                                                                                                                 | Dépend de l'exploitant ; signalé à chaque démarrage (checklist, L4)                                                                                                                                                    |
| Ce qui entoure les vérifications diffère encore selon que le compte existe : l'incrément de `failed_login_attempts` n'a lieu que pour un compte                                                                                                                                                                 | Non mesuré : la connexion n'est pas écrite. À mesurer en Phase 1                                                                                                                                                       |
| Si le coût est changé en un seul déploiement, les instances de l'ancienne configuration ne comptent pas le nouveau coût parmi les coûts en usage : un hash écrit entre-temps au nouveau coût y est distinguable                                                                                                 | Fenêtre bornée au déploiement ; déduit. Le changement en deux déploiements décrit plus haut la ferme (checklist, L4)                                                                                                   |
| La durée totale d'une tentative dit combien de coûts sont en usage                                                                                                                                                                                                                                              | Ce n'est pas un secret                                                                                                                                                                                                 |
| Un compte dont le titulaire ne revient jamais garde son coût : l'exploitant le laisse déclaré, ou le retire et accepte que ce compte redevienne distinguable. Invalider ces hash imposerait une réinitialisation : c'est une décision de périmètre produit, qui relèverait de Régis KIKI et n'est pas prise ici | Conséquence assumée                                                                                                                                                                                                    |

Le verrouillage est la limite qui compte. Le modèle de menaces ne la relevait pas : I-01 décrivait
des réponses identiques sur `login` alors que `423` distingue un compte existant dès la sixième
tentative. Elle ne retire pas son intérêt à la décision : le canal temporel se lit en une ou deux
requêtes et en silence, le verrouillage en six, en verrouillant le compte. La fermer modifie ce que
voit le titulaire d'un compte verrouillé (réponse générique à la place de `423` et de
`retryAfterSec`) ou la sémantique du compteur (`FR-AUTH-05`) : cela touche le périmètre produit, et
aucun amendement n'est écrit ici. Régis KIKI a tranché depuis : c'est l'objet de A26, dans la
[révision sur le verrouillage](#révision-du-25-décembre-2026--verrouillage-et-énumération-par-login).

### Pour `@authbase/crypto`

Rien à changer pour appliquer A25. Le coût d'un hash stocké se déduit aujourd'hui de
`passwordHashNeedsRehash(hash, { memoryCostKiB })`, essayé pour chaque coût en usage ; une fonction
qui rend directement le coût mémoire d'un hash stocké, après les mêmes contrôles que
`verifyPassword`, éviterait cette boucle. À ajouter avec le service de connexion, en Phase 1.

### Vérifications

Exécuté : les durées par coût ; la suite à deux coûts et la suite d'origine, dans les cinq cas ; un
hash à un coût qui n'est pas en usage ; les refus de `@authbase/crypto` hors de la plage ; la
requête qui compte les hash stockés par coût, sur la migration `0000` de `7bd7f04` avec des hash de
`@authbase/crypto` à trois coûts.

Non vérifié : la connexion elle-même, qui n'existe pas ; la durée mesurée à travers le réseau et le
reverse proxy ; le comportement de la file Argon2 sous charge ; une autre machine que celle de la
revue, dont dépendent les durées mais pas la suite d'opérations.

## Révision du 25 décembre 2026 — verrouillage et énumération par `login`

### Constat

`FR-AUTH-05` compte les échecs dans `users.failed_login_attempts` et, pendant le verrouillage,
répond `423 ACCOUNT_LOCKED` sans vérifier le hash. Seul un compte existant peut être verrouillé :
cinq mots de passe faux, puis un sixième essai, disent si un email a un compte, ce que la limite
`rl:login:ip_email` (10 requêtes par 15 min) permet. La révision précédente le relevait sans le
trancher : la correction change ce que voit le titulaire d'un compte verrouillé.

Sur un modèle de `FR-AUTH-04` et de `FR-AUTH-05` tels que la 1.3.0 les écrit, construit avec
`@authbase/crypto` (`main`, `7055aac`), coûts en usage 19 456 et 65 536 Kio :

| Six mots de passe faux de suite | Réponses 1 à 5            | Réponse 6                                  |
| :------------------------------ | :------------------------ | :----------------------------------------- |
| Email avec compte               | `401 INVALID_CREDENTIALS` | `423 ACCOUNT_LOCKED`, `retryAfterSec: 299` |
| Email sans compte               | `401 INVALID_CREDENTIALS` | `401 INVALID_CREDENTIALS`                  |

La durée distingue aussi. La réponse d'un compte verrouillé part sans aucune vérification Argon2id,
en moins de 0,1 ms dans le modèle ; celle d'un email inconnu part après la suite de `SEC-03`, soit
plus de 50 ms. Changer le code de la réponse sans exécuter la suite laisserait le même canal,
lisible à la durée.

### Décision

Régis KIKI, propriétaire de la spécification, a tranché le 25 décembre 2026 : pendant le
verrouillage, `login` répond `401 INVALID_CREDENTIALS`, après la même suite de vérifications
Argon2id que les autres tentatives ; le titulaire d'un compte verrouillé ne voit plus « compte
verrouillé » ni `retryAfterSec` sur `login`. La décision touche le périmètre produit, et c'est son
propriétaire qui l'a prise. Elle ne touche aucune décision figée `DEC-01` à `DEC-04`.

Ce qui suit fixe ce que cette décision laissait ouvert.

| Question                                                     | Décision                                                                                   | Raison                                                                                                                                                                                                      |
| :----------------------------------------------------------- | :----------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Le verrouillage reste-t-il en base ?                         | Oui. `failed_login_attempts`, `locked_until` et les seuils 5, 10 et 15 ne changent pas     | Le verrouillage reste la défense contre la force brute (S-01). Seule sa réponse change                                                                                                                      |
| La suite Argon2id s'exécute-t-elle pendant le verrouillage ? | Oui, en entier ; le verrouillage n'est évalué qu'après la dernière vérification            | Sans elle, la durée dit ce que le code ne dit plus. Je n'ai pas trouvé de raison de ne pas le faire : voir « Calcul », plus bas                                                                             |
| Que vaut le bon mot de passe pendant le verrouillage ?       | Rien : `401`, comme un mot de passe faux. Le résultat de la vérification n'est pas utilisé | C'est ce qui fait du verrouillage un verrouillage : un essai, même juste, n'apprend rien à celui qui le fait                                                                                                |
| Le compteur bouge-t-il pendant le verrouillage ?             | Non : ni `failed_login_attempts`, ni `locked_until`                                        | C'est le comportement de la 1.3.0, où le hash n'était pas vérifié. Compter ces tentatives déplacerait les seuils et prolongerait le verrouillage du titulaire qui réessaie ; rien n'a été décidé en ce sens |
| L'événement `auth.account_locked`                            | Toujours émis, au franchissement d'un seuil                                                | Inchangé                                                                                                                                                                                                    |
| Le journal d'une tentative pendant le verrouillage           | `auth.login_failed` avec `reason: "account_locked"`, valeur nouvelle                       | Le support et la détection doivent voir ce que la réponse ne montre plus                                                                                                                                    |
| L'alerte email                                               | Elle reste, et reste en Phase 2. Elle est envoyée hors du traitement de la requête         | Elle devient le seul moyen pour le titulaire d'apprendre le verrouillage. Envoyée pendant la requête, elle allongerait la tentative qui franchit un seuil, ce qui n'arrive que pour un compte existant      |
| Le code `ACCOUNT_LOCKED` et le statut `423`                  | Retirés du catalogue : plus aucun endpoint ne les renvoie                                  | Voir « Où `423` était déclaré », plus bas                                                                                                                                                                   |

La ligne « L'alerte email » est la décision de A26, à la 1.4.0. A28 l'avance ensuite en Phase 1 :
voir [la révision sur l'UX du verrouillage](#révision-du-25-décembre-2026--ux-du-verrouillage-en-phase-1).

**Calcul.** La 1.3.0 justifiait l'absence de vérification par l'épuisement du processeur. Cette
économie ne valait que pour un compte existant et verrouillé : une tentative sur un email inconnu
exécute déjà la suite, et c'est elle que choisit qui veut faire calculer le serveur. Le travail
maximal d'une requête ne change donc pas. Ce qui le borne reste ce qui le bornait : les limites de
débit de la section 6.3, appliquées avant tout hachage, et la file bornée des vérifications (D-01).
Une tentative sur un compte verrouillé coûte désormais ce que coûte une tentative sur un email
inconnu, pas plus.

**Ordre d'évaluation.** Après la dernière vérification : l'existence du compte, puis son
verrouillage, puis le résultat, puis le statut. Le verrouillage passe avant toute autre issue : un
compte verrouillé dont le mot de passe est juste ne reçoit ni session, ni challenge MFA, ni
`403 EMAIL_NOT_VERIFIED` sur la connexion d'interaction.

**Écritures.** La suite dure plusieurs dizaines de millisecondes, et le verrouillage est maintenant
évalué après elle : l'état lu avant les vérifications ne vaut plus. L'issue d'une tentative est donc
décidée par une écriture conditionnelle sur la ligne du compte, pas par une lecture suivie
d'écritures.

- **Échec** : une seule instruction, conditionnée à l'absence de verrouillage, incrémente le
  compteur et écrit `locked_until` quand le nouveau compte atteint un seuil. Si elle ne modifie
  aucune ligne, le compte était verrouillé : rien n'est écrit, et le motif journalisé est
  `account_locked`.
- **Réussite** : une seule instruction, conditionnée à ce que le compte soit alors `active` et non
  verrouillé, remet le compteur à zéro et écrit le hash recalculé s'il y en a un. La session n'est
  créée que si cette instruction a modifié la ligne, et dans la même transaction ; le challenge
  MFA, qui est dans Redis, n'est créé qu'après elle. Si elle ne modifie aucune ligne, la réponse
  est `401`.

Ma première rédaction de cette révision (`062fcff`) disait seulement que l'incrément et la remise à
zéro étaient « conditionnés à l'absence de verrouillage ». Deux remarques de relecture sur la PR #5
ont montré que cela ne suffisait pas : tant que les tentatives d'une rafale sont en cours de
vérification, aucune n'a encore écrit le verrouillage, et la condition reste vraie pour toutes ;
et rien ne liait la création de la session à cette condition. Les deux sont fondées, et
reproduites sur PostgreSQL 16.16 avec les tables `users` et `sessions` de la migration de
`d4a0b6a`, une connexion par tentative.

Vingt mots de passe faux qui s'achèvent ensemble sur un compte sans échec, vingt séries par
exécution, bornes relevées sur quatre exécutions :

| Écriture de l'échec                                                    | Compteur final | Verrouillage | `auth.account_locked` |
| :--------------------------------------------------------------------- | :------------- | :----------- | :-------------------- |
| Verrouillage évalué sur la ligne lue avant les vérifications           | 20             | 60 min       | 8 fois                |
| Incrément conditionnel, verrouillage écrit par une seconde instruction | 6 à 19         | 5 à 60 min   | 1 à 7 fois            |
| Une instruction conditionnelle qui incrémente et écrit le verrouillage | 5              | 5 min        | 1 fois                |

Un bon mot de passe, pendant les vérifications duquel cinq échecs verrouillent le compte :

| Écriture de la réussite                                                   | Session | État du compte ensuite            |
| :------------------------------------------------------------------------ | :------ | :-------------------------------- |
| Lecture du verrouillage, puis session et remise à zéro écrites séparément | Ouverte | Compteur à 0, verrouillage effacé |
| Une instruction conditionnelle, la session dans sa transaction            | Refusée | Compteur à 5, verrouillé 5 min    |

Avec les deux instructions retenues, un bon mot de passe et vingt faux lâchés ensemble, 200 séries :
le compte finit toujours à 5 échecs, verrouillé 5 min, avec un seul événement `auth.account_locked` ;
une session n'existe que dans les séries où la remise à zéro a été écrite avant le verrouillage (28
à 51 séries selon l'exécution).

Reproduit au niveau d'isolation par défaut, `READ COMMITTED`, où une instruction qui attend une
ligne réévalue sa condition sur la version validée. À un niveau plus strict, PostgreSQL refuse
l'écriture concurrente (`40001`) au lieu de la réévaluer, et la tentative doit être rejouée ; non
essayé.

### Où `423` était déclaré

Le retrait a été vérifié endroit par endroit, dans la spécification 1.3.0 et dans
`@authbase/contracts` (`cursor/p0-contracts-2d95`, `26bdbcc`).

| Endroit                                                                 | Ce qui y est écrit                                                                                                                        | Ce qu'il devient                                                                                                      |
| :---------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------- |
| `FR-AUTH-04`, erreurs des deux routes de connexion                      | `423 ACCOUNT_LOCKED` (avec `retryAfterSec`)                                                                                               | Retiré                                                                                                                |
| `FR-AUTH-05`                                                            | `423 ACCOUNT_LOCKED` sans re-vérifier le hash                                                                                             | Remplacé                                                                                                              |
| Section 4.2, catalogue des codes                                        | La ligne `ACCOUNT_LOCKED`, seul code de statut `423`                                                                                      | Ligne retirée : `FR-AUTH-04` et `FR-AUTH-05` étaient ses deux seuls usages                                            |
| Section 6.4, ligne « Brute-force »                                      | Le test « déclenchement `423` »                                                                                                           | Réécrit                                                                                                               |
| Section 4.1, inventaire des endpoints                                   | Les réponses `200` seulement                                                                                                              | Rien à changer                                                                                                        |
| Section 3.4, connexion d'interaction                                    | Ne cite pas `423`, mais ne dit pas qui l'emporte du verrouillage ou de `EMAIL_NOT_VERIFIED`                                               | Une phrase ajoutée                                                                                                    |
| `@authbase/contracts` : `endpoints.login`, `endpoints.interactionLogin` | `ACCOUNT_LOCKED` parmi les erreurs ; ce sont les deux seuls endpoints qui le déclarent                                                    | Retiré                                                                                                                |
| `@authbase/contracts` : `errors.ts`, `openapi.json`, `README.md`, tests | `API_ERROR_STATUS.ACCOUNT_LOCKED`, `AccountLockedDetailsSchema`, son entrée dans `API_ERROR_DETAILS_SCHEMAS`, la description d'`ApiError` | Retirés                                                                                                               |
| Endpoints authentifiés par une session qui redemandent le mot de passe  | `FR-AUTH-08`, `FR-MFA-03`, `FR-ACCT-05` : aucun ne déclare `423`                                                                          | Rien à retirer. Un `423` n'y révélerait aucun compte, la session le prouvant déjà ; la spécification n'en prévoit pas |

Le code est retiré plutôt que gardé en réserve : dans `@authbase/contracts`, les erreurs d'un
endpoint sont typées par le catalogue (`readonly ApiErrorCode[]`), et un code que le catalogue ne
connaît pas ne peut être ni déclaré ni renvoyé par inadvertance. S'il fallait un jour verrouiller
un endpoint authentifié, un amendement le réintroduirait.

### A26 — Sections 2.1 (`FR-AUTH-04`, `FR-AUTH-05`), 3.4, 4.2, 4.4, 6.1 (`SEC-03`, `SEC-13`), 6.4 et 7.2

À appliquer à la version 1.3.0.

**1. `FR-AUTH-04`.** Dans la première cellule, remplacer « la même que le compte existe ou non et
quel que soit son statut. » par :

> la même que le compte existe ou non, quel que soit son statut et qu'il soit verrouillé ou non.

et « Si valide et `status = 'active'` : » par :

> Si valide, `status = 'active'` et compte non verrouillé (`FR-AUTH-05`) :

Dans la seconde cellule, remplacer « **Erreurs** : `401 INVALID_CREDENTIALS` (email inconnu, mot de
passe erroné ou compte `suspended`/`deleted` — message strictement identique),
`423 ACCOUNT_LOCKED` (avec `retryAfterSec`), `429 RATE_LIMITED`. » par :

> **Erreurs** : `401 INVALID_CREDENTIALS` (email inconnu, mot de passe erroné, compte `suspended`/`deleted`, ou compte verrouillé quel que soit alors le mot de passe — même statut, mêmes en-têtes et même corps, `requestId` mis à part), `429 RATE_LIMITED`.

**2. `FR-AUTH-05`.** Dans la première cellule, remplacer « chaque échec d'authentification
incrémente atomiquement `users.failed_login_attempts`. » par :

> chaque échec d'authentification incrémente `users.failed_login_attempts` par une instruction unique, conditionnée à l'absence de verrouillage, qui écrit aussi `locked_until` quand le nouveau compte atteint un seuil.

et « En Phase 2, envoie une alerte email dès le premier verrouillage. » par :

> En Phase 2, envoie une alerte email dès le premier verrouillage, hors du traitement de la requête : la réponse ne l'attend pas.

Remplacer toute la seconde cellule (« Pendant `locked_until > now()`, toute tentative sur le compte
retourne `423 ACCOUNT_LOCKED` sans re-vérifier le hash (évite l'épuisement CPU). Un reset password
réussi ou une connexion réussie après expiration remet le compteur à `0`. ») par :

> Pendant `locked_until > now()`, toute tentative de connexion sur le compte exécute la suite de vérifications de `SEC-03`, puis échoue avec `401 INVALID_CREDENTIALS`, que le mot de passe soit juste ou faux : la réponse est celle d'un email inconnu, sans `retryAfterSec` ni en-tête `Retry-After`. Le résultat de la vérification n'est pas utilisé : la tentative n'incrémente pas `failed_login_attempts`, ne modifie pas `locked_until`, ne recalcule pas le hash, ne crée ni session ni challenge MFA, et journalise `auth.login_failed` avec `reason: "account_locked"`. Le verrouillage est évalué après la suite, par l'écriture qui décide de l'issue et non sur l'état lu avant les vérifications : pour un échec, l'incrément conditionnel ; pour une réussite, une remise à zéro conditionnée à ce que le compte soit alors `active` et non verrouillé. Si cette écriture ne modifie aucune ligne, la réponse est `401 INVALID_CREDENTIALS` ; ni session ni challenge MFA n'est créé sans elle, la session l'est dans sa transaction, et le hash recalculé n'est écrit que par elle. Aucune réponse de `login` ne dit qu'un compte est verrouillé, ni pour combien de temps. Un reset password réussi ou une connexion réussie après expiration remet le compteur à `0`.

**3. Section 3.4, étape 3.** Ajouter, en première puce sous « Soumission Login » :

> - Si le compte est verrouillé (`FR-AUTH-05`) → `401 INVALID_CREDENTIALS`, que le mot de passe soit juste ou faux et avant toute autre issue ci-dessous.

**4. Section 4.2.** Supprimer la ligne `ACCOUNT_LOCKED` (`423`). Remplacer l'usage normatif de
`INVALID_CREDENTIALS` par :

> Identifiants invalides (message unifié pour email inconnu, mauvais mot de passe, compte suspendu/supprimé ou compte verrouillé).

**5. Section 4.4.** Remplacer la ligne `auth.login_failed` par :

```markdown
| `auth.login_failed` | Échec mot de passe, statut inactif ou tentative pendant un verrouillage | `{ reason: "invalid_credentials" \| "inactive_status" \| "account_locked", failedAttempts? }` |
```

La ligne `auth.account_locked` ne change pas.

**6. `SEC-03`.** Trois remplacements dans le texte de la 1.3.0 :

- « Toute tentative de connexion qui n'est pas arrêtée par une limite de débit ou par un
  verrouillage exécute » devient :

  > Toute tentative de connexion qui n'est pas arrêtée par une limite de débit exécute, que le compte soit verrouillé ou non,

- « après cette suite, quel que soit le statut du compte ; » devient :

  > après cette suite, quel que soit le statut du compte et qu'il soit verrouillé ou non ;

- « L'existence du compte, le résultat et le statut ne sont évalués » devient :

  > L'existence du compte, son verrouillage (`FR-AUTH-05`), le résultat et le statut ne sont évalués

**7. `SEC-13`.** Ajouter à la fin de la cellule :

> Sur les deux routes de connexion (`/api/v1/auth/login` et `/api/v1/interactions/:uid/login`), un compte verrouillé répond comme un email inconnu (`FR-AUTH-05`) : ni le statut, ni le corps, ni les en-têtes, ni la suite d'opérations Argon2id ne dépendent du verrouillage.

**8. Section 6.4, ligne « Brute-force & Credential Stuffing ».** Remplacer « `oidc-conformance` :
déclenchement `423` et `429` vérifiés. » par :

> `oidc-conformance` : verrouillage vérifié (après 5 échecs, le bon mot de passe reçoit le `401` d'un email inconnu, puis ouvre la session à l'expiration) et déclenchement `429` vérifié.

**9. Section 7.2, écran `/login`.** Remplacer « Aucun message distinguant « email inexistant » de
« mauvais mot de passe ». » par :

> Aucun message distinguant « email inexistant », « mauvais mot de passe » et « compte verrouillé » ; aucun délai d'attente affiché à la suite d'un `401`.

Révision `MINOR` à mon sens (1.4.0) : aucune implémentation ne renvoie `423`, et
`@authbase/contracts` n'est pas fusionné. L'agent Spécifications en juge.

### Pour `@authbase/contracts`

À faire par l'agent qui tient `cursor/p0-contracts-2d95` ; rien n'y est poussé depuis cette
branche.

- `src/endpoints.ts` : retirer `'ACCOUNT_LOCKED'` des erreurs de `login` et d'`interactionLogin`.
- `src/errors.ts` : retirer `ACCOUNT_LOCKED: 423` d'`API_ERROR_STATUS`, `AccountLockedDetailsSchema`
  et son type, son entrée dans `API_ERROR_DETAILS_SCHEMAS`, et sa mention dans la description
  d'`ApiErrorSchema`.
- `src/audit.ts` : `auth.login_failed.reason` devient
  `z.enum(['invalid_credentials', 'inactive_status', 'account_locked'])`.
- `README.md` (la ligne qui cite « `retryAfterSec` for a locked account ») et `openapi.json`,
  régénéré.
- Tests : ceux d'`errors.test.ts` et d'`endpoints.test.ts` qui citent `ACCOUNT_LOCKED`, celui
  d'`audit.test.ts` qui fixe la liste des motifs, et V3h ci-dessous.

### Tests que l'implémentation doit avoir

V1f remplace le V1f de la révision précédente. Les autres portent le numéro de la ligne V3 de la
checklist.

| #   | Cas                                                                                                                                                                                                                                                                                                                        |
| :-- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V1f | Compte verrouillé : la suite des vérifications est celle de V1a, avec un mot de passe faux comme avec le bon, que le compte soit actif ou `suspended`                                                                                                                                                                      |
| V3a | Réponse : pour un compte verrouillé, avec un mot de passe faux puis avec le bon, le statut, les en-têtes et le corps (`requestId` mis à part) sont ceux d'un email inconnu ; ni `retryAfterSec`, ni `Retry-After`, ni cookie de session                                                                                    |
| V3b | État : une tentative pendant le verrouillage ne change ni `failed_login_attempts`, ni `locked_until`, ni `password_hash` ; aucune session, aucun challenge MFA ; une entrée `auth.login_failed` de motif `account_locked`                                                                                                  |
| V3c | Six mots de passe faux de suite sur un email avec compte, puis sur un email sans compte : les deux séries de réponses sont identiques ; `auth.account_locked` est émis une fois, à la cinquième tentative                                                                                                                  |
| V3d | À l'expiration : le bon mot de passe ouvre la session et remet le compteur à zéro ; un mot de passe faux reprend le compte des échecs où il s'était arrêté (6 après un verrouillage à 5) ; les seuils 10 et 15 sont inchangés                                                                                              |
| V3e | Les deux routes de connexion ; sur celle de l'interaction, un compte verrouillé dont l'email n'est pas vérifié, avec le bon mot de passe, reçoit `401` et non `403 EMAIL_NOT_VERIFIED`, et aucune session n'est posée                                                                                                      |
| V3f | Vingt tentatives simultanées avec un mot de passe faux sur un compte sans échec : le compteur finit à 5, le compte est verrouillé 5 min, `auth.account_locked` est émis une fois                                                                                                                                           |
| V3g | Bon mot de passe sur un compte qu'une rafale d'échecs verrouille pendant ses vérifications : `401`, ni session ni challenge MFA, compteur et verrouillage intacts. Lâché avec la rafale : une session n'existe que si la remise à zéro a été écrite avant le verrouillage, et le compte finit verrouillé dans les deux cas |
| V3h | `@authbase/contracts` : `ACCOUNT_LOCKED` n'est plus un code du catalogue, aucun endpoint ne déclare le statut `423`, et `account_locked` est un motif accepté d'`auth.login_failed`                                                                                                                                        |

### Ce que la décision coûte, et ce qu'elle ne ferme pas

| Limite                                                                                                                                                                                                                                                   | Nature                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Le titulaire d'un compte verrouillé saisit le bon mot de passe et lit « identifiants invalides », sans savoir pourquoi ni pour combien de temps. Jusqu'à la Phase 2, aucun message ne le lui dit                                                         | Conséquence de la décision A26, assumée alors par son propriétaire. La réinitialisation du mot de passe lève le verrouillage (`FR-AUTH-07`), et le lien « Mot de passe oublié » est sur l'écran. A28 décide ensuite le message générique et l'alerte email en Phase 1                                                                                                                                                                                                                                                         |
| Le verrouillage volontaire du compte d'un tiers (D-02) devient invisible pour sa victime : au-delà de 15 échecs, une tentative par heure, à l'expiration, suffit à reverrouiller le compte pour 60 min, et la victime n'y voit que des échecs ordinaires | Aggravé par la décision, en Phase 1 surtout. Même sortie : la réinitialisation remet le compteur à zéro. A28 ajoute ensuite le message générique de `/login` et l'alerte email en Phase 1                                                                                                                                                                                                                                                                                                                                     |
| Ce qui entoure les vérifications diffère encore : l'écriture du compteur n'a lieu que pour un compte existant et non verrouillé ; la tentative qui franchit un seuil écrit en plus `locked_until` et `auth.account_locked`                               | Non mesuré : la connexion n'est pas écrite. À mesurer en Phase 1, avec la limite de même nature de la révision précédente                                                                                                                                                                                                                                                                                                                                                                                                     |
| Un essai juste fait pendant le verrouillage est perdu pour celui qui le fait, attaquant compris : rien ne lui dit que le mot de passe était le bon                                                                                                       | Voulu                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Un challenge MFA émis avant le verrouillage reste utilisable pendant sa durée de vie (300 s)                                                                                                                                                             | Inchangé ; le mot de passe avait été vérifié avant le verrouillage. Hors de cet amendement                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Constat voisin, hors de cet amendement : une connexion en cours de vérification avec l'ancien mot de passe, qui s'achève après une réinitialisation ou un changement de mot de passe                                                                     | Reproduit sur PostgreSQL avec l'instruction de réussite de cette révision : la session est ouverte, alors que `FR-AUTH-07` vient de révoquer les autres ; et si le hash est recalculé (A25), l'instruction écrit le hash de l'ancien mot de passe par-dessus le nouveau, ce qui annule la réinitialisation. Une condition de plus dans la même instruction, `password_hash` égal au hash vérifié, refuse les deux (reproduit). Non écrit dans A26, qui porte sur le verrouillage : à décider, ce serait un amendement de plus |

Deux suites possibles, que cet amendement ne prend pas parce qu'elles déplacent le périmètre d'une
phase ou le texte d'un écran :

- avancer l'alerte email du verrouillage à la Phase 1, où l'envoi d'emails existe déjà (`FR-AUTH-01`,
  `FR-AUTH-08`) : le titulaire retrouverait, dans sa boîte, l'information que `login` ne donne
  plus, sans que l'appelant la voie ;
- faire dire au message d'erreur de l'écran `/login`, le même pour tout `401`, qu'après plusieurs
  essais il faut attendre ou réinitialiser le mot de passe.

Ces deux suites ont été décidées ensuite par Régis KIKI, toutes les deux : voir
[A28](#révision-du-25-décembre-2026--ux-du-verrouillage-en-phase-1). Le texte de A26 ci-dessus
reste celui de la décision de la 1.4.0.

### Vérifications

Exécuté : le modèle de `FR-AUTH-04` et de `FR-AUTH-05`, dans leur rédaction de la 1.3.0 et dans
celle de A26, avec `@authbase/crypto` de `main` (`7055aac`) et deux coûts en usage. Dans la
rédaction de la 1.3.0, huit cas donnent trois réponses distinctes (un `401` et deux `423` que
sépare `retryAfterSec`) et deux suites d'opérations, et la sixième réponse sépare un email avec
compte d'un email sans compte. Dans celle de A26, les huit cas (email inconnu, mot de passe faux
sur un compte à chaque coût, compte verrouillé avec un mot de passe faux puis avec le bon, compte
verrouillé dont le hash est à l'autre coût, compte `suspended`, compte verrouillé et `suspended`)
donnent une seule réponse et une seule suite, `19456+65536` ; les deux séries de six réponses sont identiques ; une
tentative pendant le verrouillage ne change ni le compteur ni `locked_until` ; à l'expiration, le
bon mot de passe ouvre la session et remet le compteur à zéro. Le modèle est séquentiel.

Exécuté aussi, sur PostgreSQL 16.16 et les tables de la migration de `d4a0b6a` : les écritures de
la rubrique « Écritures », sous des tentatives simultanées. Les vérifications Argon2id y sont
remplacées par une barrière que toutes les tentatives attendent avant d'écrire.

Non vérifié : tout ce qui tient au service de connexion, qui n'existe pas. Le modèle et les
instructions SQL sont les miens :
ils montrent que le texte s'implémente avec ce que `@authbase/crypto` et PostgreSQL offrent et qu'il
ne se contredit pas, pas qu'une implémentation le respecte. Le challenge MFA, qui vit dans Redis,
n'a pas été essayé. Les durées de ce modèle ne sont pas exploitables au-delà
de l'écart entre 0 et 50 ms : la machine de revue était bruyante (médianes dispersées de 6 à 19 ms
selon la série, sur quatre séries, sans ordre stable entre les cas). L'écart dû aux écritures en base n'est pas
mesuré.

## Révision du 25 décembre 2026 — course entre connexion et changement de mot de passe

Régis KIKI a tranché : cette course est l'amendement séparé A27. A26 reste le verrouillage
(`FR-AUTH-05`, `SEC-13`) et n'est pas réécrit ici.

### Constat

A26 décide l'issue d'une connexion par une écriture conditionnelle. La réussite remet le compteur à
zéro seulement si le compte est alors `active` et non verrouillé ; ni session ni challenge MFA n'est
créé sans cette écriture, et le hash recalculé n'est écrit que par elle. Cette condition ne lit pas
`password_hash`.

Une connexion qui a vérifié un mot de passe peut donc s'achever après une réinitialisation
(`FR-AUTH-07`) ou un changement (`FR-AUTH-08`). L'écriture de réussite actuelle, conditionnée
seulement à un compte `active` et non verrouillé, peut alors ouvrir une session que la
réinitialisation vient de révoquer, et, si le hash est recalculé, réécrire l'ancien mot de passe
par-dessus le nouveau.

Le constat voisin, déjà écrit sous A26, le disait : reproduit sur PostgreSQL avec l'instruction de
réussite de A26, la session est ouverte, alors que `FR-AUTH-07` vient de révoquer les autres ; et
si le hash est recalculé (A25), l'instruction écrit le hash de l'ancien mot de passe par-dessus le
nouveau, ce qui annule la réinitialisation. Une condition de plus dans la même instruction,
`password_hash` égal au hash vérifié, refuse les deux (reproduit). A26 ne l'écrivait pas.

Cette condition ne suffit pas si la révocation précède la mise à jour du hash. La spécification
1.4.0 énumère les actions de `FR-AUTH-07` ; elle n'impose pas leur ordre dans une transaction.
`FR-AUTH-08` ne dit même pas quand `password_hash` est écrit par rapport à la révocation des
autres sessions. Si la révocation précède la mise à jour de `password_hash`, une connexion dont
l'écriture de réussite voit encore l'ancien hash peut insérer une session pendant que la mise à
jour attend le verrou de ligne. La révocation ne voit pas cette session.

### Décision

Régis KIKI, propriétaire de la spécification, a tranché le 25 décembre 2026 : l'écriture de
réussite de connexion exige aussi que `password_hash` soit égal au hash que cette tentative a
vérifié. Si l'écriture ne modifie aucune ligne, la réponse est `401 INVALID_CREDENTIALS` ; ni
session, ni challenge MFA, ni hash recalculé. La décision ne touche aucune décision figée
`DEC-01` à `DEC-04`. Elle ne change pas ce que voit un titulaire dont le mot de passe n'a pas
changé pendant la tentative.

Ce qui suit fixe ce que cette décision laissait ouvert.

| Question                                                    | Décision                                                                                              | Raison                                                                                                                                   |
| :---------------------------------------------------------- | :---------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------- |
| Quelle valeur comparer ?                                    | Le `password_hash` lu pour cette tentative, celui que la suite de `SEC-03` a vérifié                  | C'est le hash de l'ancien mot de passe si une réinitialisation ou un changement a eu lieu ensuite                                        |
| Où poser la condition ?                                     | Dans la même instruction de réussite que A26, avec `active` et l'absence de verrouillage              | Une lecture suivie d'écritures laisserait la même fenêtre que le verrouillage                                                            |
| Que faire si aucune ligne n'est modifiée ?                  | `401 INVALID_CREDENTIALS` ; ni session, ni challenge MFA, ni hash recalculé                           | La tentative n'a plus le mot de passe courant ; la réponse est celle d'un échec ordinaire                                                |
| La suite Argon2id change-t-elle ?                           | Non                                                                                                   | La course se joue après les vérifications, à l'écriture                                                                                  |
| Le verrouillage de A26 change-t-il ?                        | Non                                                                                                   | A26 reste `FR-AUTH-05` et `SEC-13`                                                                                                       |
| Dans quel ordre `FR-AUTH-07` et `FR-AUTH-08` écrivent-ils ? | `password_hash` d'abord, puis révocation des sessions et des refresh tokens, dans la même transaction | Sinon une connexion peut insérer une session que la révocation ne voit pas, pendant que la mise à jour du hash attend le verrou de ligne |
| Qui se dispute la ligne `users` ?                           | L'écriture de réussite de connexion et cette mise à jour de `password_hash`                           | C'est ce verrou qui fait voir le nouveau hash à la connexion, ou l'ancien à la mise à jour, jamais les deux à la fois                    |

**Écriture de réussite.** Une seule instruction, conditionnée à ce que le compte soit alors
`active`, non verrouillé, et que `password_hash` soit égal au hash que cette tentative a vérifié,
remet le compteur à zéro et écrit le hash recalculé s'il y en a un. La session n'est créée que si
cette instruction a modifié la ligne, et dans la même transaction ; le challenge MFA, qui est dans
Redis, n'est créé qu'après elle. Si elle ne modifie aucune ligne, la réponse est
`401 INVALID_CREDENTIALS`.

**Ordre de `FR-AUTH-07` et de `FR-AUTH-08`.** Dans la même transaction, `password_hash` est mis à
jour avant la révocation des sessions et des refresh tokens. L'écriture de réussite de connexion
et cette mise à jour se disputent la même ligne `users`. Révoquer d'abord n'est plus un ordre
permis.

### A27 — Sections 2.1 (`FR-AUTH-04`, `FR-AUTH-05`, `FR-AUTH-07`, `FR-AUTH-08`), 3.4 et 6.1 (`SEC-03`)

À appliquer à la version 1.4.0, soit 1.5.0.

**1. `FR-AUTH-04`.** Dans la première cellule, remplacer « Si valide, `status = 'active'` et compte
non verrouillé (`FR-AUTH-05`) : remet `failed_login_attempts = 0` et `locked_until = NULL` et
recalcule le hash au coût configuré s'il en diffère (`SEC-03`). » par :

> Si valide, `status = 'active'`, compte non verrouillé (`FR-AUTH-05`) et `password_hash` égal au hash que cette tentative a vérifié : remet `failed_login_attempts = 0` et `locked_until = NULL` et recalcule le hash au coût configuré s'il en diffère (`SEC-03`). Cette remise à zéro n'a lieu que par l'écriture de réussite de `FR-AUTH-05`.

Dans la seconde cellule, remplacer « **Erreurs** : `401 INVALID_CREDENTIALS` (email inconnu, mot de
passe erroné, compte `suspended`/`deleted`, ou compte verrouillé quel que soit alors le mot de
passe — même statut, mêmes en-têtes et même corps, `requestId` mis à part), `429 RATE_LIMITED`. »
par :

> **Erreurs** : `401 INVALID_CREDENTIALS` (email inconnu, mot de passe erroné, compte `suspended`/`deleted`, compte verrouillé quel que soit alors le mot de passe, ou écriture de réussite refusée parce que `password_hash` n'est plus celui que la tentative a vérifié — même statut, mêmes en-têtes et même corps, `requestId` mis à part), `429 RATE_LIMITED`.

**2. `FR-AUTH-05`.** Dans la seconde cellule, remplacer « pour une réussite, une remise à zéro
conditionnée à ce que le compte soit alors `active` et non verrouillé. » par :

> pour une réussite, une remise à zéro conditionnée à ce que le compte soit alors `active`, non verrouillé, et que `password_hash` soit égal au hash que cette tentative a vérifié.

Le reste de la cellule, y compris « Si cette écriture ne modifie aucune ligne, la réponse est
`401 INVALID_CREDENTIALS` », ne change pas : l'écriture y désigne désormais celle qui porte aussi
la condition sur `password_hash`.

**3. `FR-AUTH-07`.** Dans la première cellule, remplacer « met à jour `password_hash`, marque
`consumed_at = now()`, remet `failed_login_attempts = 0` / `locked_until = NULL`, **révoque toutes
les sessions IdP actives** et **tous les `refresh_tokens` actifs** de l'utilisateur, » par :

> dans une même transaction, met à jour `password_hash` avant de révoquer les sessions et les refresh tokens, marque `consumed_at = now()`, remet `failed_login_attempts = 0` / `locked_until = NULL`, **révoque toutes les sessions IdP actives** et **tous les `refresh_tokens` actifs** de l'utilisateur,

Ajouter à la fin de la première cellule :

> Une connexion qui a vérifié l'ancien mot de passe et dont l'écriture de réussite s'achève après cette mise à jour de `password_hash` ne crée ni session ni challenge MFA et n'écrit pas de hash recalculé (`FR-AUTH-04`, `FR-AUTH-05`). L'écriture de réussite de connexion et cette mise à jour de `password_hash` se disputent la même ligne `users`.

**4. `FR-AUTH-08`.** Dans la première cellule, remplacer « Effectue une **rotation de l'ID de la
session courante** (nouveau `token_hash` + nouveau cookie `__Host-authbase_sid`), **révoque toutes
les autres sessions actives** et les `refresh_tokens` qui leur sont attachés, » par :

> met à jour `password_hash`, puis, dans la même transaction, effectue une **rotation de l'ID de la session courante** (nouveau `token_hash` + nouveau cookie `__Host-authbase_sid`) et **révoque toutes les autres sessions actives** et les `refresh_tokens` qui leur sont attachés,

Ajouter à la fin de la première cellule :

> Une connexion qui a vérifié l'ancien mot de passe et dont l'écriture de réussite s'achève après cette mise à jour de `password_hash` ne crée ni session ni challenge MFA et n'écrit pas de hash recalculé (`FR-AUTH-04`, `FR-AUTH-05`). L'écriture de réussite de connexion et cette mise à jour de `password_hash` se disputent la même ligne `users`.

**5. Section 3.4, étape 3.** Ajouter, en deuxième puce sous « Soumission Login », après la puce du
verrouillage :

> - Si l'écriture de réussite ne modifie aucune ligne parce que `password_hash` n'est plus celui que la tentative a vérifié (`FR-AUTH-04`, `FR-AUTH-05`) → `401 INVALID_CREDENTIALS`, sans session ni challenge MFA.

**6. `SEC-03`.** Remplacer « À la connexion réussie, un hash dont le coût diffère du coût configuré
est recalculé au coût configuré. » par :

> À la connexion réussie, un hash dont le coût diffère du coût configuré est recalculé au coût configuré, et n'est écrit que par l'écriture de réussite de `FR-AUTH-05`, qui exige que `password_hash` soit encore celui que la tentative a vérifié.

Révision `MINOR` à mon sens (1.5.0) : aucune implémentation de la connexion n'existe. L'agent
Spécifications en juge.

### Tests que l'implémentation doit avoir

| #    | Cas                                                                                                                                                                                                                                                                                                                                                                                     |
| :--- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| V16a | Connexion avec l'ancien mot de passe, dont les vérifications s'achèvent après une réinitialisation (`FR-AUTH-07`) : `401 INVALID_CREDENTIALS`, aucune session, aucun challenge MFA, `password_hash` égal à celui écrit par la réinitialisation                                                                                                                                          |
| V16b | Même cas, avec un hash dont le coût diffère du coût configuré : le hash recalculé de l'ancien mot de passe n'est pas écrit par-dessus le nouveau                                                                                                                                                                                                                                        |
| V16c | Même cas après un changement de mot de passe (`FR-AUTH-08`) : `401`, aucune session nouvelle, le hash reste celui du changement, la session courante tournée par `FR-AUTH-08` n'est pas révoquée par cette tentative                                                                                                                                                                    |
| V16d | Connexion avec le nouveau mot de passe, commencée après la réinitialisation ou le changement : la session s'ouvre comme une connexion ordinaire                                                                                                                                                                                                                                         |
| V16e | Les deux routes de connexion ; sur celle de l'interaction, aucune session n'est posée et l'interaction n'est pas finalisée                                                                                                                                                                                                                                                              |
| V16f | Écriture de réussite : l'instruction exige `password_hash` égal au hash vérifié, en plus de `active` et de l'absence de verrouillage ; si elle ne modifie aucune ligne, ni session, ni challenge MFA, ni hash recalculé                                                                                                                                                                 |
| V16g | Réinitialisation puis, sans course, connexion avec l'ancien mot de passe : `401` ; connexion avec le nouveau : session ouverte. Les sessions révoquées par `FR-AUTH-07` restent révoquées                                                                                                                                                                                               |
| V16h | Ordre de `FR-AUTH-07` et de `FR-AUTH-08` : `password_hash` est mis à jour avant la révocation des sessions et des refresh tokens, dans la même transaction. Une révocation lancée avant la mise à jour du hash, avec une connexion concurrente à l'ancien mot de passe, n'est plus un ordre permis. Après l'ordre exigé, aucune session créée par l'ancien mot de passe ne reste active |

### Ce que la décision ne ferme pas

| Limite                                                                                                                                                                        | Nature                                                                                                                                                                                    |
| :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Deux connexions réussies simultanées, quand la première recalcule le hash (A25) : la seconde peut voir `password_hash` déjà changé et recevoir `401` avec le bon mot de passe | Coût de la condition retenue, qui compare le hash stocké et non le mot de passe. Un nouvel essai, après la première connexion, réussit. Non mesuré : le service de connexion n'existe pas |
| Un challenge MFA créé avant la réinitialisation ou le changement reste utilisable pendant sa durée de vie (300 s)                                                             | Hors de cet amendement, comme le challenge créé avant un verrouillage (A26). Le mot de passe avait été vérifié, et l'écriture de réussite avait déjà eu lieu                              |
| Une tentative d'échec encore en cours de vérification peut incrémenter le compteur après que `FR-AUTH-07` l'a remis à zéro                                                    | Course voisine, sur l'écriture d'échec, que A27 ne traite pas                                                                                                                             |
| `FR-AUTH-08` exige le mot de passe courant : une connexion concurrente avec ce mot de passe, commencée avant le changement, est refusée par A27 si elle s'achève après        | Voulu                                                                                                                                                                                     |
| Ce que l'écriture de A26 ne fermait déjà pas (durée des écritures, alerte email du verrouillage)                                                                              | Inchangé dans A27 ; A26 n'est pas rouvert. L'alerte email est ensuite avancée en Phase 1 par A28                                                                                          |

### Vérifications

Non réexécuté dans cette révision : le service de connexion n'existe pas. Le constat et la
condition `password_hash` égal au hash vérifié avaient été reproduits sur PostgreSQL avec
l'instruction de réussite de A26, et consignés alors comme hors de A26. Cette révision écrit la
décision ; elle ne refait pas cette reproduction.

## Révision du 25 décembre 2026 — UX du verrouillage en Phase 1

A26 a fermé l'énumération par le verrouillage : `login` répond `401 INVALID_CREDENTIALS` comme
pour un email inconnu. Deux suites restaient ouvertes, parce qu'elles déplacent le périmètre
d'une phase ou le texte d'un écran. Régis KIKI a retenu les deux, le 25 décembre 2026. C'est
l'amendement A28. A26 et A27 ne sont pas rouverts : la réponse API, la suite Argon2id et les
écritures conditionnelles restent celles de la 1.5.0.

| Question                       | Décision                                                                                                                                  | Pourquoi                                                                                                                                            |
| :----------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------- |
| L'alerte email du verrouillage | En Phase 1, dès le premier verrouillage et à chaque verrouillage suivant. Envoyée à l'adresse du compte, hors du traitement de la requête | L'envoi d'emails existe déjà en Phase 1 (`FR-AUTH-01`, `FR-AUTH-08`). Le titulaire retrouve, dans sa boîte, l'information que `login` ne donne plus |
| Le message de `/login`         | Après tout `401 INVALID_CREDENTIALS`, le même texte générique : après plusieurs essais, il faut attendre ou réinitialiser le mot de passe | Le message ne dépend ni de l'existence de l'email, ni du verrouillage. Il ne dit pas qu'un compte est verrouillé, ni pour combien de temps          |
| La réponse de `login`          | Inchangée : `401 INVALID_CREDENTIALS`, sans `423`, sans `ACCOUNT_LOCKED`, sans `retryAfterSec`                                            | A26 reste la règle d'anti-énumération                                                                                                               |

### A28 — Sections 2.1 (`FR-AUTH-05`), 6.1 (`SEC-13`), 6.4 et 7.2

**1. `FR-AUTH-05`.** La phase passe de `P1/P2` à `P1`. Remplacer « En Phase 2, envoie une alerte
email dès le premier verrouillage, hors du traitement de la requête : la réponse ne l'attend
pas. » par :

> En Phase 1, dès le premier verrouillage et à chaque verrouillage suivant, envoie une alerte email à l'adresse du compte, hors du traitement de la requête : la réponse ne l'attend pas. L'email dit que le compte a été verrouillé après plusieurs essais, et qu'il faut attendre ou réinitialiser le mot de passe. Aucun email n'est envoyé pour un email sans compte.

**2. `SEC-13`.** Ajouter à la fin de la cellule :

> Le message affiché sur `/login` après un `401 INVALID_CREDENTIALS` est le même texte générique, que l'email existe ou non et que le compte soit verrouillé ou non (section 7.2).

**3. Section 7.2, écran `/login`.** Après la phrase sur l'absence de message distinctif, ajouter :

> Après tout `401 INVALID_CREDENTIALS`, l'écran affiche le même message générique : identifiants invalides ; après plusieurs essais, il faut attendre ou réinitialiser le mot de passe. Ce message ne dit pas qu'un compte est verrouillé, ni pour combien de temps, et il est identique que l'email existe ou non.

La phrase « aucun délai d'attente affiché » reste : le message dit d'attendre, sans compte à
rebours et sans `retryAfterSec`.

### Ce que la décision change, et ce qu'elle ne ferme pas

| Limite                                                                                                                        | Nature                                                                                                                                      |
| :---------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------ |
| Le titulaire lit toujours « identifiants invalides » sur `/login`, y compris avec le bon mot de passe pendant le verrouillage | Inchangé depuis A26. Le message générique et l'email lui disent d'attendre ou de réinitialiser, sans confirmer le verrouillage à l'appelant |
| L'email part seulement s'il existe un compte, et seulement au franchissement d'un seuil                                       | Voulu. L'envoi hors requête évite d'allonger la tentative qui franchit le seuil                                                             |
| L'écart de durée des écritures qui entourent les vérifications                                                                | Inchangé ; à mesurer en Phase 1                                                                                                             |

### Vérifications

Non exécuté : le service de connexion et l'écran `/login` n'existent pas. À vérifier en Phase 1 :
après le cinquième échec sur un compte, un email part vers l'adresse du compte et la réponse
HTTP reste le `401` d'un email inconnu ; six échecs sur un email sans compte n'envoient aucun
email ; après tout `401`, `/login` affiche le même texte, sans durée de verrouillage.

## Points documentaires encore ouverts sur la PR #5

Ces trois points étaient relevés dans la description de la PR. Aucun n'élargit le produit.

### Nom de l'événement de réutilisation d'un refresh token

Le blueprint nomme `refresh_token.reuse_detected`. La spécification nomme
`oidc.refresh_reuse_detected` (`SEC-10`, catalogue 4.4). Les documents de cette PR suivent la
spécification : ADR-0001 (I6), la checklist (O8) et le modèle de menaces (E-04). Aucun d'eux
n'écrit l'autre nom. Rien n'est à clarifier dans ces documents.

### `SEC-08` et les clients natifs ou CLI

`SEC-08` exige le schéma `https://` en production pour `redirect_uri` et
`post_logout_redirect_uri` (`http://localhost` et `http://127.0.0.1` seulement hors production).
Le glossaire décrivait un client public comme une « SPA pure, application mobile native, CLI ».
`FR-P3-04` place le Device Authorization Grant (CLI/TV) en Phase 3. L'écart était réel : un client
natif qui s'appuie sur un schéma d'URI privé, ou un CLI qui s'appuie sur une boucle locale en
`http` hors des deux hôtes déjà nommés, ne peut pas s'enregistrer sous `SEC-08` tel qu'il est
écrit.

Régis KIKI a tranché le 25 décembre 2026 : garder `SEC-08` strict et borner le glossaire
(amendement A29, spécification 1.7.0). En Phase 1, seuls les clients web s'enregistrent.
`https://` est obligatoire en production ; `http://localhost` et `http://127.0.0.1` seulement
hors production ; tout schéma privé est refusé. Les applications natives et les CLI ne sont pas
des clients de la Phase 1.

### Confiance dans les en-têtes `X-Forwarded-*` (S-10)

Le modèle de menaces le disait : S-10 ne reposait sur aucune exigence écrite. La spécification
décrivait `TRUST_PROXY`, le routage qui préservait `X-Forwarded-*`, et `sessions.ip_address`
comme « IP client normalisée depuis `X-Forwarded-For` de confiance », sans dire qui est de
confiance ni qu'un en-tête fourni par le client est ignoré.

Régis KIKI a tranché le 25 décembre 2026 : adopter `SEC-16` avec une liste explicite de pairs
TCP de confiance (amendement A30, spécification 1.7.0). `apps/idp-api` et `apps/web` n'honorent
`X-Forwarded-For`, `X-Forwarded-Proto` et `X-Forwarded-Host` que lorsque le pair TCP direct
appartient à `TRUSTED_PROXY_PEERS`. Le reverse proxy écrase ces en-têtes à l'entrée.
`TRUST_PROXY=true` sans liste de pairs ne suffit pas.

## Révision du 25 décembre 2026 — `SEC-08` et `SEC-16` avant la Phase 1

Décisions de Régis KIKI. Spécification 1.7.0, avec l'amendement A31 de l'ADR-0004.

### A29 — `SEC-08` et glossaire

`SEC-08` reste la règle d'URI. Le glossaire du client `public` désigne en Phase 1 une SPA web.
Une application native ou une CLI ne s'enregistre pas. Un schéma privé est refusé.

### A30 — `SEC-16`

> **SEC-16** | **En-têtes de transfert & pairs de confiance** | `apps/idp-api` et `apps/web` n'honorent `X-Forwarded-For`, `X-Forwarded-Proto` et `X-Forwarded-Host` que lorsque l'adresse TCP du pair direct appartient à la liste explicite `TRUSTED_PROXY_PEERS`. Un `X-Forwarded-*` reçu d'un pair hors de cette liste est ignoré. L'adresse IP de la limitation de débit (`SEC-12`), de l'audit et de `sessions.ip_address` est celle que le proxy de confiance a écrite. Le reverse proxy écrase ces en-têtes à l'entrée. `AUTHBASE_PUBLIC_ORIGIN` reste fixé par configuration.

La checklist M7 et L2, et l'hypothèse H5, restent les points de revue et de déploiement ; elles
citent désormais `SEC-16`.
