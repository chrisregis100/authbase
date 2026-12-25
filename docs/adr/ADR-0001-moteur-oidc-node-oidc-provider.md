# ADR-0001 — Moteur OIDC : `node-oidc-provider` dans `apps/idp-api`

| Champ       | Valeur                                                                                                                 |
| :---------- | :--------------------------------------------------------------------------------------------------------------------- |
| Statut      | Accepté (décision figée `DEC-01`, section 1.5) ; écarts E1 à E5 tranchés, spécification v1.1.0                         |
| Date        | 25 décembre 2026                                                                                                       |
| Auteur      | Architecte & Sécurité OIDC                                                                                             |
| Concerne    | `apps/idp-api`, `packages/db`, `packages/crypto`, `packages/sdk`                                                       |
| Version lue | `oidc-provider` 9.16.3 (sources du paquet npm, 25 décembre 2026)                                                       |
| Écarts      | E1 à E5, tranchés par Régis KIKI le 25 décembre 2026 : voir « Écarts entre la spécification et le moteur : décision ». |

## Contexte

AuthBase SSO est un fournisseur d'identité : la conformité OAuth 2.0 / OpenID Connect et la
résistance aux attaques décrites par la RFC 9700 sont le produit lui-même. Le moteur protocolaire
porte `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, `/oauth/logout` et `/.well-known/*`
(spécification, section 3.1) ; `/oauth/userinfo` est servi par une route d'AuthBase depuis la
décision E1. Les contraintes qui pèsent sur ce choix :

- la spécification impose PKCE `S256` pour tous les clients, la rotation des refresh tokens avec
  détection de réutilisation, le paramètre `iss` (RFC 9207), `prompt=none` pour le SSO silencieux,
  puis le Back-Channel Logout en Phase 2 ;
- le schéma PostgreSQL est défini par AuthBase (section 5), pas par une bibliothèque ;
- les écrans (`/login`, `/consent`) vivent dans `apps/web`, séparé du service protocolaire ;
- l'authentification des utilisateurs (Argon2id, sessions, verrouillage, audit) reste du code
  AuthBase, exposé par les contrats de `@authbase/contracts`.

## Options étudiées

| Critère                 | A. `node-oidc-provider` + Hono                                                     | B. `better-auth` + plugin `oidcProvider`                     | C. Moteur maison Hono + `jose`                     |
| :---------------------- | :--------------------------------------------------------------------------------- | :----------------------------------------------------------- | :------------------------------------------------- |
| Conformité              | Certifié OpenID (Basic, Config, RP-Initiated et Back-Channel Logout, FAPI)         | Flux principaux ; cas limites et Back-Channel moins éprouvés | Tout est à écrire et à faire certifier             |
| Maîtrise du schéma      | Totale : le moteur ne parle qu'à un adaptateur que nous écrivons                   | Partielle : schéma dicté par la bibliothèque                 | Totale                                             |
| Séparation IdP / UI     | Native : les interactions sont déléguées par redirection                           | Couplée au runtime Next.js                                   | Native                                             |
| Effort initial          | Moyen : adaptateur, interactions, correspondance des sessions                      | Faible                                                       | Élevé, avec un audit de sécurité complet à la clé  |
| Surface à auditer       | Notre configuration, notre adaptateur, nos interactions                            | La bibliothèque, son plugin et notre intégration             | La totalité du protocole                           |
| Dépendances d'exécution | `koa`, `jose`, `debug`                                                             | Arbre plus large                                             | `jose`                                             |
| Risque principal        | Mainteneur unique ; modèle interne (`Session`, `Grant`) à faire coïncider au nôtre | Écarts de conformité découverts tard                         | Vulnérabilités subtiles, veille RFC à notre charge |

L'option C revient à réécrire ce que l'option A a déjà fait certifier. L'option B optimise la
vitesse d'un produit dont l'OIDC serait accessoire, ce qui n'est pas le cas ici.

## Décision

`apps/idp-api` est un service Node.js 22 qui sert l'API interne avec Hono et délègue le protocole à
`oidc-provider`, monté dans le même processus.

1. **Montage.** `Provider` étend `Koa` : `provider.callback()` est un gestionnaire Node
   `(req, res)`. Hono tourne sur `@hono/node-server` et lui transmet les objets Node bruts pour
   `/oauth/*`, sauf `/oauth/userinfo` (E1), et pour `/.well-known/*`. Les appels `provider.interactionDetails(req, res)` et
   `provider.interactionResult(req, res, …)` de la section 3.4 exigent ces mêmes objets bruts.
2. **Routes.** L'option `routes` du moteur porte les chemins de la spécification :
   `authorization: '/oauth/authorize'`, `token: '/oauth/token'`, `revocation: '/oauth/revoke'`,
   `end_session: '/oauth/logout'`, `jwks: '/.well-known/jwks.json'`. La reprise d'interaction est
   alors `/oauth/authorize/:uid`, ce que `@authbase/contracts` impose à `redirectTo`.
   `/oauth/userinfo` n'est pas une route du moteur : `features.userinfo` est désactivé et une route
   Hono d'AuthBase sert ce chemin (E1).
3. **Persistance.** Un adaptateur AuthBase répartit les modèles du moteur : `Interaction` dans Redis
   (`authbase:oidc:Interaction:<uid>`), codes, refresh tokens et consentements dans PostgreSQL.
4. **Ce que le moteur ne fait pas.** Authentification, sessions IdP, consentements, audit, limitation
   de débit, CSRF de l'API interne, en-têtes de sécurité et, depuis la décision E1, `/oauth/userinfo`
   restent du code AuthBase.
5. **Configuration durcie.** `features.devInteractions` désactivé (activé par défaut dans le
   moteur), `pkce.required` toujours vrai, `rotateRefreshToken` vrai, `clientAuthMethods` limité à
   `client_secret_basic`, `client_secret_post`, `none`, `responseTypes` limité à `code`,
   algorithmes de signature limités à `RS256` et `ES256`, enregistrement dynamique, introspection,
   flux implicite, device flow et CIBA laissés désactivés.

## Conséquences

### Positives

- Les validations les plus exposées (PKCE, `redirect_uri`, `prompt`, usage unique du code, rotation
  des refresh tokens, `iss` dans la réponse d'autorisation, `logout_token`) viennent d'un moteur
  certifié. Le moteur n'accepte que `S256` : `plain` n'existe pas dans son code.
- Le schéma de données reste celui de la section 5.
- Le Back-Channel Logout et les Resource Indicators de la Phase 2 et 3 sont des options à activer.

### Contraintes d'intégration, vérifiées dans les sources

| #   | Constat                                                                                                                                     | Conséquence pour l'implémentation                                                                                                                       | Vérification                                                                      |
| :-- | :------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------- |
| I1  | `interactionResult` et `interactionDetails` prennent `req` et `res` de Node.                                                                | `apps/idp-api` dépend de `@hono/node-server` ; pas de runtime Edge, ce que `DEC-04` exclut déjà.                                                        | Test d'intégration du parcours d'interaction.                                     |
| I2  | Le cookie d'interaction reçoit pour `Path` le chemin de la page d'interaction, surchargé par `cookies.short`.                               | Définir `cookies.short.path = '/'`, sans quoi le préfixe `__Host-` est refusé par le navigateur et le cookie n'atteint pas `/api/v1/interactions/:uid`. | Test E2E : `Set-Cookie` de `/oauth/authorize` porte `Path=/`.                     |
| I3  | La valeur d'un jeton opaque est son identifiant : l'adaptateur reçoit le jeton lui-même comme clé, et la charge utile le répète dans `jti`. | L'adaptateur stocke `SHA-256(id)` et retire `jti` de la charge utile, sinon `SEC-05` est violée.                                                        | Test : aucune valeur de jeton émise n'apparaît dans PostgreSQL ni dans Redis.     |
| I4  | `Client#compareClientSecret` compare en clair ; l'appel est attendu (`await`).                                                              | Le surcharger par la vérification HMAC-SHA-256 avec poivre (`SEC-05`).                                                                                  | Test : le secret en clair n'est jamais lu depuis la base.                         |
| I5  | Le moteur a son propre modèle `Session` et génère un `sid` aléatoire par client.                                                            | Faire correspondre la session du moteur à la ligne `sessions` et fixer le `sid` émis à `sessions.id` (`Session#sidFor`).                                | Test : `id_token.sid` égale `sessions.id` ; la révocation invalide `prompt=none`. |
| I6  | La détection de réutilisation révoque par `grantId`.                                                                                        | Faire correspondre `grantId` et `family_id`, puis émettre `oidc.refresh_reuse_detected` et révoquer la session (`SEC-10`).                              | Test : rejouer `R1` après `R2` invalide `R2`.                                     |
| I7  | La confirmation de déconnexion est une page HTML rendue par le moteur (`logoutSource`).                                                     | La remplacer pour obtenir la redirection vers `/logout/confirm` de la section 3.1.                                                                      | Test E2E de déconnexion sans `id_token_hint`.                                     |
| I8  | Les erreurs d'autorisation sans redirection sont rendues par `renderError`.                                                                 | Rediriger vers `/error` de `apps/web` sans refléter de paramètre non échappé.                                                                           | Test : `redirect_uri` inconnue, aucune redirection vers elle.                     |
| I9  | Les types TypeScript viennent de `@types/oidc-provider` (DefinitelyTyped), publiés séparément.                                              | Isoler le moteur derrière `apps/idp-api/src/oidc/**` ; figer les deux versions ensemble.                                                                | `pnpm typecheck`.                                                                 |
| I10 | Le moteur embarque Koa : deux piles HTTP cohabitent.                                                                                        | Les en-têtes de la section 6.2 et la limitation de débit de `/oauth/*` se posent dans Hono, avant la délégation.                                        | Test des en-têtes sur chaque route `/oauth/*`.                                    |
| I11 | Mainteneur unique, licence MIT, correctifs de sécurité sur la branche 9.x uniquement.                                                       | Version figée dans le catalogue, montée de version soumise au gate sécurité, suite de conformité rejouée à chaque montée.                               | `pnpm audit` en CI, `tests/oidc-conformance`.                                     |

### Écarts entre la spécification et le moteur : décision

Cinq points ne pouvaient pas être satisfaits par simple configuration. Conformément à la règle
« zéro dérive silencieuse » (section 10.1), ils ont été soumis au propriétaire de la spécification avant
l'implémentation de `apps/idp-api/src/oidc/**`, chacun avec une recommandation.

| Champ         | Valeur                                                                                               |
| :------------ | :--------------------------------------------------------------------------------------------------- |
| Décideur      | Régis KIKI, propriétaire de la spécification                                                         |
| Date          | 25 décembre 2026                                                                                     |
| Décision      | Les cinq recommandations de cet ADR sont retenues, sans modification.                                |
| Spécification | Version 1.1.0 (journal, section 10.5) ; textes en 3.1, 3.2, 3.4 et `SEC-06`                          |
| Contrats      | `@authbase/contracts` suit la version 1.1.0 : `AccessTokenClaimsSchema.jti`, `COOKIE_NAMES.*.resume` |

| #   | Écart constaté (spécification v1.0.0 et moteur)                                                                                                                                                                                                 | Décision retenue                                                                                                                                                                                                                                                                                                                                        | Spécification v1.1.0 | Vérification                                                                                                                                                   |
| :-- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| E1  | L'`access_token` est un JWT RFC 9068 « accepté par `/oauth/userinfo` ». Le moteur n'émet un JWT que pour une audience, et son `userinfo` rejette tout jeton porteur d'une audience (`token audience prevents accessing the userinfo endpoint`). | `/oauth/userinfo` est servi par une route Hono d'AuthBase, qui vérifie elle-même le JWT : signature (liste blanche `RS256`, `ES256`), `iss`, `aud` contenant `/oauth/userinfo`, `exp` et `nbf`, scope `openid`, puis grant et session `sid` ni révoqués ni expirés. L'alternative (jeton opaque par défaut, JWT sur demande de `resource`) est écartée. | 3.1, 3.2             | Tests de la route : `alg: none`, `HS256`, signature altérée, autre `iss`, `aud` sans `/oauth/userinfo`, jeton expiré, sans `openid`, session ou grant révoqué. |
| E2  | `jti` de l'`access_token` devait être un UUIDv7. Le moteur génère un identifiant aléatoire, qui est aussi sa clé de révocation.                                                                                                                 | `jti` est l'identifiant unique opaque du moteur. Le `jti` du `logout_token` reste un UUIDv7.                                                                                                                                                                                                                                                            | 3.2                  | `contracts` : `AccessTokenClaimsSchema` accepte un `jti` opaque et refuse un `jti` vide.                                                                       |
| E3  | Tous les cookies devaient porter le préfixe `__Host-`. Le moteur force le `Path` du cookie de reprise à `/oauth/authorize/<uid>`, ce que ce préfixe interdit.                                                                                   | Le cookie de reprise s'appelle `__Secure-authbase_resume` (`authbase_resume` en développement HTTP) : `HttpOnly; Secure; SameSite=Lax; Path=/oauth/authorize/<uid>`, sans `Domain`. C'est le seul cookie hors préfixe `__Host-`.                                                                                                                        | 3.4, `SEC-06`        | Test E2E : attributs de `Set-Cookie` ; une reprise avec le cookie d'une autre interaction échoue.                                                              |
| E4  | Rien n'excluait une interaction par onglet. Avec `Path=/` (I2), une seconde demande d'autorisation remplace le cookie d'interaction de la première.                                                                                             | Une interaction à la fois par navigateur. La première reçoit `404 INTERACTION_NOT_FOUND` et `apps/web` propose de recommencer la connexion depuis l'application cliente.                                                                                                                                                                                | 3.4                  | Test E2E : deux demandes dans le même navigateur, la première affiche l'écran de reprise.                                                                      |
| E5  | Refresh token : inactivité de 14 jours et durée absolue de 30 jours. `ttl.RefreshToken` fixe une durée à l'émission ; la durée absolue part de l'émission initiale (`iiat`).                                                                    | L'expiration est recalculée à chaque rotation : `min(émission initiale de la famille + 30 jours, maintenant + 14 jours)`, dans `ttl.RefreshToken`.                                                                                                                                                                                                      | 3.2                  | Test avec horloge simulée : jeton refusé après 14 jours sans usage ; famille refusée après 30 jours malgré des rotations.                                      |

Conséquences pour l'implémentation :

- **E1.** La validation du JWT à `/oauth/userinfo` n'est plus celle du moteur certifié : c'est du
  code AuthBase, soumis au gate sécurité au même titre que `apps/idp-api/src/oidc/**`
  ([checklist](../security/security-review-checklist.md), point O17 ; modèle de menaces, S-12). Le
  document de découverte doit continuer d'annoncer `userinfo_endpoint`, que le moteur n'écrit plus
  quand `features.userinfo` est désactivé : il s'ajoute par l'option `discovery`. La valeur exacte
  de `aud` et la façon de la faire émettre par le moteur sont fixées par l'ADR-0004 (E6).
- **E3.** La valeur du cookie de reprise est l'`uid` de l'interaction, comme celle du cookie
  d'interaction. Le moteur le pose sans `Domain` et avec `HttpOnly`, quelle que soit la
  configuration ; son nom vient de `cookies.names.resume` et `SameSite=Lax` de `cookies.short`.
  `Secure` n'est posé que si le moteur voit la requête en HTTPS : derrière le reverse proxy, cela
  suppose `provider.proxy = true`, sans quoi le navigateur refuse un cookie préfixé. Le moteur ne
  compare pas ce cookie à l'`uid` du chemin : la reprise est gardée par le cookie d'interaction
  (ADR-0004, E10).
- **E4.** `INTERACTION_NOT_FOUND` est déjà déclaré sur chaque endpoint d'interaction de
  `@authbase/contracts` ; aucun contrat ne change. L'écran affiché est décrit par l'ADR-0004 (E7).

Cinq points constatés ensuite, E6 à E10, sont traités dans
l'[ADR-0004](./ADR-0004-precisions-protocole-oidc-revue-phase-0.md) : audience de l'`access_token`,
écran d'une interaction interrompue, erreurs de `/oauth/authorize`, leur trace d'audit, garde de la
reprise. Il ajoute les contraintes d'intégration I12 à I15.

### Sécurité et migration

- Toute modification de `apps/idp-api/src/oidc/**` passe le gate sécurité
  ([checklist](../security/security-review-checklist.md)).
- Le remplacement du moteur resterait possible sans toucher les applications clientes : elles ne
  dépendent que des endpoints standard et de `@authbase/sdk`. Il imposerait en revanche de réécrire
  l'adaptateur et les interactions, et de repasser la suite de conformité.
- Les écarts E1 à E5 ont donné lieu à la version 1.1.0 de la spécification, selon le protocole de
  la section 10.2. Tout nouvel écart découvert pendant l'implémentation suit le même chemin : il
  est ajouté à cet ADR, ou à un ADR qui le prolonge, avec une recommandation, puis tranché avant
  d'être codé.
