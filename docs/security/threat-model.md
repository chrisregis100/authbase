# Modèle de menaces — AuthBase SSO

| Champ       | Valeur                                                                        |
| :---------- | :---------------------------------------------------------------------------- |
| Version     | 1.0 — 25 décembre 2026                                                        |
| Responsable | Architecte & Sécurité OIDC                                                    |
| Source      | Spécification v1.0.0, section 6 (`SEC-01` à `SEC-15`, tableaux 6.2, 6.3, 6.4) |
| Méthode     | STRIDE par frontière de confiance, puis couverture de la RFC 9700 (section 4) |
| Périmètre   | Phase 1 ; les menaces propres à la Phase 2 sont marquées `P2`                 |

Chaque menace porte un identifiant stable, une contre-mesure rattachée à une exigence de la
spécification, et une méthode de vérification. Une menace sans vérification automatisée n'est pas
considérée comme couverte. La [checklist de revue](./security-review-checklist.md) s'applique aux
PRs sensibles et renvoie à ces identifiants.

## 1. Système étudié

### Actifs

| Actif                                                | Propriété à protéger          | Emplacement                                                      |
| :--------------------------------------------------- | :---------------------------- | :--------------------------------------------------------------- |
| Mots de passe                                        | Confidentialité               | `users.password_hash` (Argon2id)                                 |
| Session IdP                                          | Confidentialité, intégrité    | Cookie `__Host-authbase_sid`, `sessions.token_hash`, cache Redis |
| `authorization_code`, `refresh_token`                | Confidentialité, usage unique | Navigateur, RP, digests SHA-256 en base                          |
| `access_token`, `id_token`                           | Intégrité, audience           | RP ; jamais stockés par AuthBase                                 |
| Clés privées JWKS                                    | Confidentialité, intégrité    | `signing_keys.private_key_encrypted` (AES-256-GCM)               |
| `client_secret`                                      | Confidentialité               | `oauth_clients.client_secret_hash` (HMAC-SHA-256 poivré)         |
| Clé maître, poivre, secrets de signature des cookies | Confidentialité               | Variables d'environnement                                        |
| Registre des clients (`redirect_uris`)               | Intégrité                     | `oauth_clients`                                                  |
| Consentements                                        | Intégrité                     | `consents`                                                       |
| Journal d'audit                                      | Intégrité, absence de secrets | `audit_logs` (ajout seul)                                        |
| Jetons envoyés par email                             | Confidentialité, usage unique | Boîte de l'utilisateur, `verification_tokens` (SHA-256)          |

### Frontières de confiance

| #   | Frontière                                  | Ce qui la traverse                               |
| :-- | :----------------------------------------- | :----------------------------------------------- |
| F1  | Navigateur ↔ reverse proxy                 | Cookies, formulaires, redirections OIDC          |
| F2  | Application cliente (RP) ↔ `/oauth/*`      | `client_secret`, codes, jetons                   |
| F3  | Reverse proxy ↔ `apps/idp-api`, `apps/web` | En-têtes `X-Forwarded-*`, adresse IP du client   |
| F4  | `apps/web` ↔ `/api/v1/*`                   | Requêtes de l'interface, même origine (`DEC-02`) |
| F5  | `apps/idp-api` ↔ PostgreSQL, Redis         | Données au repos, état éphémère                  |
| F6  | `apps/idp-api` ↔ fournisseur d'email       | Liens de vérification et de réinitialisation     |
| F7  | `apps/idp-api` → RP (`P2`)                 | `logout_token` vers `backchannel_logout_uri`     |
| F8  | Dépôt, CI, images                          | Dépendances, secrets de déploiement              |

### Attaquants considérés

- **A1, attaquant web** : contrôle un site que la victime visite et peut enregistrer un client OAuth
  tiers légitime.
- **A2, attaquant réseau** : observe ou modifie le trafic non chiffré, lit les journaux d'un proxy,
  l'historique ou l'en-tête `Referer`.
- **A3, utilisateur malveillant** : possède un compte et cherche à élever ses privilèges ou à
  atteindre les données d'un autre.
- **A4, lecteur de la base ou des journaux** : sauvegarde volée, injection SQL ailleurs, accès en
  lecture à la sortie standard.
- **A5, client compromis** : RP dont le `client_secret` ou les refresh tokens ont fui.

Hors périmètre : compromission de l'hôte d'exécution ou du fournisseur d'hébergement, du poste de
l'utilisateur, et de sa boîte mail.

## 2. Menaces STRIDE

Emplacement des vérifications : `contracts` désigne `packages/contracts/test` (existantes),
`crypto`, `db`, `idp-api` et `sdk` les tests unitaires ou d'intégration du package concerné,
`conformance` la suite `tests/oidc-conformance`, `e2e` la suite `tests/e2e`, `CI` un job du
workflow.

### S — Usurpation d'identité

| ID   | Menace                                                                    | Surface                            | Contre-mesure                                                                                                                  | Vérification                                                                                        |
| :--- | :------------------------------------------------------------------------ | :--------------------------------- | :----------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------- |
| S-01 | Bourrage d'identifiants et force brute                                    | `login`, `interactions/:uid/login` | Argon2id (`SEC-03`), verrouillage progressif (`FR-AUTH-05`), limites `rl:login:*` (`SEC-12`)                                   | `conformance` : 5 échecs donnent `423`, dépassement donne `429` avec `Retry-After`                  |
| S-02 | Vol du cookie de session                                                  | F1                                 | `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, sans `Domain` (`SEC-06`) ; CSP de 6.2 ; digest SHA-256 en base      | `e2e` : attributs de `Set-Cookie` ; `idp-api` : la valeur du cookie est absente de la base          |
| S-03 | Fixation de session                                                       | `login`                            | Rotation de `sessions.id` et de `token_hash` à chaque connexion, validation MFA et changement de mot de passe (`SEC-06`)       | `idp-api` : un cookie posé avant la connexion est invalide après                                    |
| S-04 | Injection d'un `authorization_code` volé                                  | `/oauth/token`                     | PKCE `S256` pour tous les clients (`SEC-01`), code lié au client et à `redirect_uri`, TTL 60 s, usage unique                   | `conformance` : mauvais `code_verifier`, PKCE absent, `plain`, autre client, double échange         |
| S-05 | Usurpation d'un client confidentiel                                       | `/oauth/token`, `/oauth/revoke`    | Secret de 256 bits, HMAC-SHA-256 poivré, comparaison en temps constant (`SEC-02`, `SEC-05`), limite `rl:oauth_token:client_ip` | `idp-api` : secret faux donne `invalid_client` ; `crypto` : comparaison à longueur égale            |
| S-06 | Application cliente trompeuse sur l'écran de connexion ou de consentement | `/login`, `/consent`               | Nom, logo, domaine extrait de `redirect_uri` et badge first-party affichés (`FR-OIDC-02`) ; `logoUrl` en `https:` seulement    | `e2e` : le domaine affiché est celui de `redirect_uri` ; `contracts` : `logoUrl` non HTTPS refusée  |
| S-07 | Mix-up de serveurs d'autorisation                                         | Callback de la RP                  | Paramètre `iss` dans toute réponse d'autorisation (RFC 9207), vérifié par le SDK avec `iss` de l'`id_token`                    | `conformance` : `iss` présent, y compris sur erreur ; `sdk` : `iss` altéré rejeté                   |
| S-08 | `id_token` forgé, rejoué ou destiné à un autre client                     | Validation dans la RP              | Liste blanche `RS256`, `ES256` ; `aud`, `exp`, `nonce` vérifiés (`@authbase/sdk`)                                              | `sdk` : `alg: none`, `HS256` avec la clé publique, `aud` différent, `nonce` faux, signature altérée |
| S-09 | Prise de compte par un jeton de réinitialisation deviné, rejoué ou périmé | `reset-password`, `verify-email`   | 256 bits, SHA-256 au repos, usage unique, TTL 30 min et 24 h, anciens jetons invalidés (`FR-AUTH-06`)                          | `idp-api` : jeton rejoué, expiré ou remplacé donne `400 TOKEN_INVALID_OR_EXPIRED`                   |
| S-10 | Usurpation de l'adresse IP ou de l'origine par `X-Forwarded-*`            | F3                                 | En-têtes de transfert acceptés du seul reverse proxy ; `AUTHBASE_PUBLIC_ORIGIN` fixé par configuration                         | `idp-api` : `X-Forwarded-For` client ignoré pour la limitation de débit et l'audit                  |
| S-11 | `logout_token` forgé (`P2`)                                               | Endpoint de déconnexion de la RP   | `typ: logout+jwt`, `iss`, `aud`, `events`, absence de `nonce`, vérifiés par `verifyLogoutToken`                                | `sdk` : `id_token` présenté comme `logout_token` rejeté                                             |

### T — Altération

| ID   | Menace                                                                              | Surface                       | Contre-mesure                                                                                                              | Vérification                                                                                                                                 |
| :--- | :---------------------------------------------------------------------------------- | :---------------------------- | :------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| T-01 | Requête intersite sur une route mutante (CSRF)                                      | `/api/v1/*`                   | `Origin` ou `Referer` égal à `AUTHBASE_PUBLIC_ORIGIN` et double soumission liée (`SEC-11`)                                 | `contracts` : `csrf` exigé sur toute route mutante ; `conformance` : `POST` sans jeton donne `403`                                           |
| T-02 | Login CSRF : la victime est connectée au compte de l'attaquant                      | `login`, callback de la RP    | `SEC-11` sur l'IdP ; `state` de 128 bits lié à un cookie `HttpOnly` dans le SDK                                            | `e2e` et `sdk` : `state` absent ou modifié rejeté                                                                                            |
| T-03 | Affectation de masse (`role`, `emailVerified`, `clientSecret`, `requirePkce`)       | Corps des requêtes            | Objets d'entrée `.strict()` (4.3)                                                                                          | `contracts` : propriété inconnue refusée sur chaque entrée, à toute profondeur                                                               |
| T-04 | Rétrogradation de PKCE (`plain`, ou `code_challenge` omis)                          | `/oauth/authorize`            | `S256` exigé par le moteur, par `require_pkce` et par la contrainte `CHECK` (`SEC-01`)                                     | `conformance` : `plain` et absence refusés ; `db` : insertion `plain` rejetée                                                                |
| T-05 | Enregistrement d'une `redirect_uri` dangereuse                                      | `admin/clients`               | `SEC-08` : ni joker, ni fragment, ni chemin relatif, ni schéma autre que `https` (`http` en boucle locale hors production) | `contracts` : cas de rejet de `uri.test.ts` ; `idp-api` : `http://localhost` refusé en production                                            |
| T-06 | Déplacement d'un chiffré d'un enregistrement à un autre                             | `signing_keys`, `mfa_factors` | AES-256-GCM avec AAD liant le contexte (`SEC-04`)                                                                          | `crypto` : déchiffrement avec un autre AAD, un IV ou un tag altéré échoue                                                                    |
| T-07 | Substitution ou rétrogradation d'une clé de signature                               | `admin/keys`, JWKS            | Machine à quatre états, une clé `active` par algorithme par index partiel unique, transitions transactionnelles (`SEC-09`) | `db` : deux clés `active` impossibles ; `idp-api` : `promote_next` avant 24 h donne `409`                                                    |
| T-08 | Élévation des scopes au consentement ou au rafraîchissement                         | `consent`, `/oauth/token`     | `approvedScopes` dans les scopes demandés et dans `allowed_scopes` ; au rafraîchissement, sous-ensemble strict du grant    | `contracts` : scope inconnu refusé ; `conformance` : scope élargi donne `invalid_scope`                                                      |
| T-09 | Modification ou suppression d'entrées d'audit                                       | `audit_logs`                  | Table en ajout seul, aucune route `PUT`, `PATCH` ou `DELETE` (`FR-ADM-05`)                                                 | `db` : aucune écriture autre que l'insertion ; rôle applicatif limité à `INSERT, SELECT` en production ; `contracts` : inventaire des routes |
| T-10 | Confusion de paramètres par réécriture d'URL (`\`, espaces, caractères de contrôle) | Validation des URIs           | URI refusée si l'analyseur d'URL la réécrirait ; comparaison exacte sans normalisation (`SEC-08`)                          | `contracts` : variations de casse, de port, de chemin et d'encodage non reconnues                                                            |
| T-11 | Injection SQL ou NoSQL par un curseur ou un filtre                                  | Listes paginées               | Curseur décodé puis validé par un schéma strict ; requêtes paramétrées par Drizzle                                         | `contracts` : curseurs malformés décodés en `null`                                                                                           |

### R — Répudiation

| ID   | Menace                                                         | Surface                  | Contre-mesure                                                                                                      | Vérification                                                                     |
| :--- | :------------------------------------------------------------- | :----------------------- | :----------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------- |
| R-01 | Action sensible sans trace                                     | Toute mutation           | Événement du catalogue 4.4 émis pour chaque mutation, avec acteur, cible, client, session, IP, agent, `request_id` | `idp-api` : chaque route mutante produit son événement ; `contracts` : catalogue |
| R-02 | Action d'administration non attribuable                        | `/api/v1/admin/*`        | `actor_user_id` obligatoire ; refus journalisés par `admin.access_denied` (`FR-ADM-01`)                            | `idp-api` : accès d'un `user` donne `403` et un événement                        |
| R-03 | Requête impossible à corréler entre réponse, journaux et audit | Observabilité            | `requestId` dans toute erreur et dans chaque entrée d'audit                                                        | `contracts` : `requestId` requis ; `idp-api` : même valeur dans les trois        |
| R-04 | Révocation ou rotation de clé sans justification               | `admin/keys/:kid/revoke` | `reason` obligatoire, enregistrée dans `admin.jwks_key_revoked`                                                    | `contracts` : `reason` vide refusée                                              |

### I — Divulgation d'information

| ID   | Menace                                                                            | Surface                                                                        | Contre-mesure                                                                                                             | Vérification                                                                                                         |
| :--- | :-------------------------------------------------------------------------------- | :----------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------- |
| I-01 | Énumération des comptes                                                           | `login`, `register`, `forgot-password`, `resend-verification`, `/oauth/revoke` | Réponses génériques identiques et vérification Argon2id factice (`SEC-13`)                                                | `contracts` : `register`, `forgot-password`, `resend-verification` n'ont que `202` ; `idp-api` : réponses identiques |
| I-02 | Fuite d'un code ou d'un jeton par `Referer`, cache ou historique                  | `/oauth/*`, `/api/v1/*`                                                        | `Referrer-Policy: no-referrer`, `Cache-Control: no-store` (`SEC-07`) ; aucun jeton dans une URL de l'API interne          | `conformance` : en-têtes de chaque réponse                                                                           |
| I-03 | Secrets dans les journaux applicatifs                                             | Sortie standard                                                                | Masquage `pino` à la source (`SEC-14`)                                                                                    | `idp-api` : chaque chemin de `SEC-14` ressort `[REDACTED]`                                                           |
| I-04 | Secrets dans `audit_logs.metadata`                                                | `audit_logs`                                                                   | Schéma strict par événement, noms de secrets interdits à la définition, valeurs en forme de secret refusées (4.4)         | `contracts` : `audit.test.ts`                                                                                        |
| I-05 | Secrets exploitables après vol de la base                                         | F5                                                                             | Argon2id, SHA-256 des jetons opaques, HMAC poivré des secrets clients, AES-256-GCM des clés privées (`SEC-03` à `SEC-05`) | `crypto` : vecteurs de test ; `idp-api` : aucune valeur émise n'est retrouvée en base                                |
| I-06 | Secret renvoyé par l'API (`client_secret_hash`, clé privée, hash de mot de passe) | Réponses `/api/v1/*`                                                           | Schémas de réponse sans champ secret ; `clientSecret` renvoyé une seule fois à la création et à la rotation               | `contracts` : `responses.test.ts`                                                                                    |
| I-07 | Détails internes dans une erreur (pile, SQL)                                      | Réponses d'erreur                                                              | Format `ApiError` unique, `INTERNAL_ERROR` sans détail                                                                    | `idp-api` : une exception inattendue donne `500` sans pile                                                           |
| I-08 | Accès aux sessions, consentements ou profil d'un autre utilisateur                | `/api/v1/account/*`                                                            | Requêtes filtrées par l'utilisateur de la session ; `404 SESSION_NOT_FOUND` et `404 CONSENT_NOT_FOUND` indistincts        | `idp-api` : l'identifiant d'un autre utilisateur donne `404`                                                         |
| I-09 | Rôle plateforme exposé aux clients tiers                                          | `id_token`, `/oauth/userinfo`                                                  | `role` n'est jamais un claim (3.3)                                                                                        | `contracts` : `scopes.test.ts` ; `conformance` : claims de `userinfo`                                                |
| I-10 | Canal temporel sur une comparaison de secret                                      | CSRF, jetons, codes                                                            | `crypto.timingSafeEqual` sur des tampons de même longueur (`SEC-02`)                                                      | `crypto` : tests ; revue : aucune comparaison `===` sur un secret                                                    |
| I-11 | Inclusion de l'interface dans un cadre (détournement de clic)                     | `/login`, `/consent`, `/account`                                               | `X-Frame-Options: DENY`, `frame-ancestors 'none'` (`SEC-07`)                                                              | `e2e` : en-têtes sur chaque page sensible                                                                            |
| I-12 | Secret commité ou présent dans une image                                          | F8                                                                             | `gitleaks` sur l'historique, variables validées au démarrage (`SEC-15`)                                                   | `CI` : job `secrets-scan`                                                                                            |

### D — Déni de service

| ID   | Menace                                                       | Surface                                              | Contre-mesure                                                                                                                        | Vérification                                                                      |
| :--- | :----------------------------------------------------------- | :--------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------- |
| D-01 | Épuisement du processeur par Argon2id                        | `login`, `register`                                  | Limites par IP et par IP et email (6.3) ; compte verrouillé répondu `423` sans recalcul ; mot de passe borné à 1024 unités en entrée | `contracts` : borne d'entrée ; `idp-api` : pas de hachage pendant le verrouillage |
| D-02 | Verrouillage volontaire du compte d'un tiers                 | `login`                                              | Verrouillage temporaire et plafonné à 60 min ; réinitialisation par email remet le compteur à zéro                                   | `idp-api` : seuils 5, 10, 15 et déverrouillage                                    |
| D-03 | Inondation d'emails vers une victime                         | `forgot-password`, `resend-verification`, `register` | `rl:forgot:*`, `rl:resend_verif:email`, `rl:register:ip`                                                                             | `idp-api` : quatrième demande en 15 min refusée                                   |
| D-04 | Inondation des endpoints protocolaires                       | `/oauth/authorize`, `/oauth/token`                   | `rl:oauth_authorize:ip`, `rl:oauth_token:client_ip`                                                                                  | `conformance` : `429` au-delà du seuil                                            |
| D-05 | Contournement des limites quand Redis est indisponible       | F5                                                   | Échec fermé : `503 SERVICE_UNAVAILABLE`                                                                                              | `idp-api` : Redis coupé, la connexion répond `503`                                |
| D-06 | Charge utile ou liste démesurée                              | `/api/v1/*`                                          | Longueurs bornées dans les schémas, `limit` entre 1 et 100, pagination par curseur                                                   | `contracts` : bornes ; `idp-api` : taille maximale du corps                       |
| D-07 | Rupture de validation des jetons pendant une rotation de clé | JWKS                                                 | Clé `next` publiée 24 h avant activation, `verify_only` conservée 24 h 15 min au moins (`SEC-09`)                                    | `sdk` : rotation de `kid` sans échec de validation                                |

### E — Élévation de privilèges

| ID   | Menace                                                                     | Surface                             | Contre-mesure                                                                                                              | Vérification                                                                                |
| :--- | :------------------------------------------------------------------------- | :---------------------------------- | :------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------ |
| E-01 | Accès à l'administration par un utilisateur ordinaire                      | `/api/v1/admin/*`                   | Rôle `admin` et statut `active` vérifiés côté serveur à chaque requête (`FR-ADM-01`)                                       | `contracts` : `admin` exigé sur chaque route ; `idp-api` : `403` et audit                   |
| E-02 | Redirection ouverte, vol de code par `redirect_uri`                        | `/oauth/authorize`, `/oauth/logout` | Comparaison exacte avec la liste enregistrée ; en cas d'échec, page d'erreur sans redirection (`SEC-08`)                   | `conformance` : variation de chemin, de requête, de sous-domaine, de schéma                 |
| E-03 | Redirection ouverte après une interaction                                  | `redirectTo`                        | `redirectTo` limité par le contrat à `/oauth/authorize/<uid>`                                                              | `contracts` : URL absolue, `//`, `javascript:` refusées                                     |
| E-04 | Rejeu d'un refresh token volé                                              | `/oauth/token`                      | Rotation systématique et révocation de toute la famille à la réutilisation (`SEC-10`)                                      | `conformance` : rejouer `R1` après `R2` invalide `R2` et émet `oidc.refresh_reuse_detected` |
| E-05 | Usage d'un jeton après révocation de la session ou du consentement         | `/oauth/token`, `prompt=none`       | Révocation en cascade des refresh tokens (`FR-ACCT-02`, `FR-ACCT-03`, `FR-AUTH-07`) ; `access_token` de 15 min au plus     | `e2e` : après révocation, rafraîchissement et SSO silencieux échouent                       |
| E-06 | Client désactivé encore utilisable                                         | `/oauth/*`, interactions            | `unauthorized_client`, `invalid_client`, `403 CLIENT_DISABLED` (`FR-ADM-04`)                                               | `idp-api` : les trois réponses                                                              |
| E-07 | Compte non vérifié obtenant un code d'autorisation                         | Interactions                        | `403 EMAIL_NOT_VERIFIED` ; `interaction_required` avec `prompt=none` (`FR-AUTH-03`)                                        | `e2e` : autorisation bloquée avant vérification                                             |
| E-08 | Consentement contourné par un client tiers                                 | `admin/clients`                     | `requireConsent` obligatoire quand `isFirstParty` est faux (`FR-OIDC-03`)                                                  | `contracts` : combinaison refusée ; `idp-api` : vérifiée sur le client fusionné             |
| E-09 | Requête serveur vers le réseau interne par `backchannel_logout_uri` (`P2`) | F7                                  | HTTPS, résolution DNS, rejet des plages privées, de boucle locale et de lien local (`SEC-08`)                              | `idp-api` : `127.0.0.1`, `169.254.169.254`, `10.0.0.1`, `::1` refusés                       |
| E-10 | Dépendance compromise ou vulnérable                                        | F8                                  | Versions figées par le catalogue et le fichier de verrouillage, `pnpm audit --audit-level=high`, image non root (`SEC-15`) | `CI` : job `audit` ; revue de tout ajout de dépendance                                      |
| E-11 | Flux déprécié réactivé (implicite, mot de passe, enregistrement dynamique) | Configuration du moteur             | `response_types: ["code"]`, grants limités à `authorization_code` et `refresh_token`                                       | `contracts` : grants refusés ; `conformance` : document de découverte                       |

## 3. Couverture de la RFC 9700

| RFC 9700                                                      | Menaces                | Position d'AuthBase                                                                                       |
| :------------------------------------------------------------ | :--------------------- | :-------------------------------------------------------------------------------------------------------- |
| 2.1.1, 4.5, 4.8 — PKCE, injection de code, rétrogradation     | S-04, T-04             | PKCE `S256` obligatoire pour tous les clients                                                             |
| 2.1.2, 2.4 — Flux implicite, mot de passe du propriétaire     | E-11                   | Non implémentés                                                                                           |
| 4.1, 4.11 — Validation de `redirect_uri`, redirection ouverte | T-05, T-10, E-02, E-03 | Comparaison exacte, aucun joker                                                                           |
| 4.2, 4.3 — Fuite par `Referer` et par l'historique            | I-02                   | `no-referrer`, `no-store`, code à usage unique de 60 s                                                    |
| 4.4 — Mix-up                                                  | S-07                   | `iss` dans la réponse d'autorisation                                                                      |
| 4.6, 4.9, 4.10 — Injection, fuite et abus d'`access_token`    | S-08, E-05             | Jetons de 15 min à audience restreinte ; pas de jeton lié à l'émetteur en Phase 1, voir risques résiduels |
| 4.7 — CSRF                                                    | T-01, T-02             | `state` côté SDK, `SEC-11` côté IdP                                                                       |
| 4.12 — Redirection 307                                        | I-02                   | Redirections `302` et `303` uniquement ; aucune donnée d'identification dans une requête redirigée        |
| 4.13 — Proxy terminant TLS                                    | S-10                   | En-têtes de transfert acceptés du seul proxy                                                              |
| 2.2.2, 4.14 — Protection des refresh tokens                   | E-04, E-05             | Rotation et détection de réutilisation                                                                    |
| 4.15 — Client se faisant passer pour le propriétaire          | S-05                   | `client_id` généré par AuthBase ; `sub` est toujours un UUIDv7 d'utilisateur                              |
| 4.16 — Détournement de clic                                   | I-11                   | `X-Frame-Options: DENY`, `frame-ancestors 'none'`                                                         |
| 4.17 — Communication dans le navigateur                       | —                      | Sans objet : aucun `postMessage`, seul `response_mode=query`                                              |
| 2.5 — Authentification du client                              | S-05                   | Secret pour les clients confidentiels ; PKCE seul pour les clients publics                                |
| 2.6 — Métadonnées, TLS de bout en bout                        | S-07, I-02             | Document de découverte publié ; HSTS                                                                      |

## 4. Couverture des exigences `SEC-*`

| Exigence | Menaces couvertes      | Exigence | Menaces couvertes            |
| :------- | :--------------------- | :------- | :--------------------------- |
| `SEC-01` | S-04, T-04             | `SEC-09` | T-07, D-07                   |
| `SEC-02` | S-05, I-10             | `SEC-10` | E-04                         |
| `SEC-03` | S-01, I-05, D-01       | `SEC-11` | T-01, T-02                   |
| `SEC-04` | T-06, I-05             | `SEC-12` | S-01, D-01, D-03, D-04, D-05 |
| `SEC-05` | S-05, I-05             | `SEC-13` | I-01                         |
| `SEC-06` | S-02, S-03             | `SEC-14` | I-03                         |
| `SEC-07` | I-02, I-11             | `SEC-15` | I-12, E-10                   |
| `SEC-08` | T-05, T-10, E-02, E-09 |          |                              |

Les menaces absentes de ce tableau (S-06 à S-11, T-03, T-08, T-09, T-11, R-01 à R-04, I-04, I-06 à
I-09, D-02, D-06, E-01, E-03, E-05 à E-08, E-11) sont couvertes par une exigence fonctionnelle, par
le protocole ou par les contrats, et non par une exigence `SEC-*`. S-10 ne repose sur aucune
exigence écrite : la confiance accordée aux en-têtes `X-Forwarded-*` est à ajouter à la
spécification.

## 5. Risques résiduels et hypothèses

| #   | Risque ou hypothèse                                                                                                                | Traitement                                                                                               |
| :-- | :--------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------- |
| H1  | Un `access_token` volé reste utilisable jusqu'à 15 min : il n'est pas lié à son détenteur (ni DPoP ni mTLS).                       | Accepté en Phase 1 ; durée courte. DPoP à étudier en Phase 3.                                            |
| H2  | La compromission de la boîte mail de l'utilisateur donne accès au compte par réinitialisation.                                     | Accepté ; réduit par la MFA en Phase 2 et par l'email d'alerte.                                          |
| H3  | La clé maître, le poivre et les secrets de cookies sont dans l'environnement : qui lit l'environnement déchiffre les clés privées. | Hors périmètre (hôte) ; version de clé prévue par `SEC-04` pour la rotation.                             |
| H4  | `SameSite=Lax` laisse passer les navigations `GET` intersites : aucune route `GET` ne doit modifier un état.                       | Point de la checklist ; `/oauth/logout` en `GET` passe par une confirmation sans `id_token_hint` valide. |
| H5  | Le reverse proxy est le seul point d'entrée : un accès direct à `apps/idp-api` contournerait `X-Forwarded-*` et les en-têtes.      | À garantir par l'infrastructure ; à vérifier au déploiement.                                             |
| H6  | Un administrateur compromis peut enregistrer un client malveillant : la MFA des administrateurs n'arrive qu'en Phase 2.            | Accepté en Phase 1 ; chaque action est journalisée.                                                      |
| H7  | La détection par forme des secrets dans l'audit est heuristique.                                                                   | La barrière structurelle est la liste fermée de propriétés ; voir I-04.                                  |
| H8  | Les cinq écarts entre la spécification et le moteur OIDC ne sont pas tranchés.                                                     | [ADR-0001](../adr/ADR-0001-moteur-oidc-node-oidc-provider.md), points E1 à E5.                           |

## 6. Évolution

Ce document est révisé à chaque changement d'un invariant `SEC-*`, à chaque nouvelle frontière de
confiance (par exemple un fournisseur d'identité amont en Phase 3) et à chaque entrée en phase. Une
menace ajoutée reçoit l'identifiant suivant de sa catégorie ; un identifiant n'est jamais réutilisé.
