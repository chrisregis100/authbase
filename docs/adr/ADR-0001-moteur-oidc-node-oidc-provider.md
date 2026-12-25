# ADR-0001 — Moteur OIDC : `node-oidc-provider` dans `apps/idp-api`

| Champ         | Valeur                                                                   |
| :------------ | :----------------------------------------------------------------------- |
| Statut        | Accepté (décision figée `DEC-01`, spécification v1.0.0, section 1.5)     |
| Date          | 25 décembre 2026                                                         |
| Auteur        | Architecte & Sécurité OIDC                                               |
| Concerne      | `apps/idp-api`, `packages/db`, `packages/crypto`, `packages/sdk`         |
| Version lue   | `oidc-provider` 9.16.3 (sources du paquet npm, 25 décembre 2026)         |
| Points à voir | 5 écarts entre la spécification et le moteur, listés en fin de document. |

## Contexte

AuthBase SSO est un fournisseur d'identité : la conformité OAuth 2.0 / OpenID Connect et la
résistance aux attaques décrites par la RFC 9700 sont le produit lui-même. Le moteur protocolaire
porte `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/revoke`, `/oauth/logout` et
`/.well-known/*` (spécification, section 3.1). Les contraintes qui pèsent sur ce choix :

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
   `/oauth/*` et `/.well-known/*`. Les appels `provider.interactionDetails(req, res)` et
   `provider.interactionResult(req, res, …)` de la section 3.4 exigent ces mêmes objets bruts.
2. **Routes.** L'option `routes` du moteur porte les chemins de la spécification :
   `authorization: '/oauth/authorize'`, `token: '/oauth/token'`, `userinfo: '/oauth/userinfo'`,
   `revocation: '/oauth/revoke'`, `end_session: '/oauth/logout'`, `jwks: '/.well-known/jwks.json'`.
   La reprise d'interaction est alors `/oauth/authorize/:uid`, ce que `@authbase/contracts` impose
   à `redirectTo`.
3. **Persistance.** Un adaptateur AuthBase répartit les modèles du moteur : `Interaction` dans Redis
   (`authbase:oidc:Interaction:<uid>`), codes, refresh tokens et consentements dans PostgreSQL.
4. **Ce que le moteur ne fait pas.** Authentification, sessions IdP, consentements, audit, limitation
   de débit, CSRF de l'API interne et en-têtes de sécurité restent du code AuthBase.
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

### Écarts entre la spécification et le moteur : à trancher

Ces cinq points ne peuvent pas être satisfaits par simple configuration. Conformément à la règle
« zéro dérive silencieuse » (section 10.1), ils doivent être tranchés avant l'implémentation de
`apps/idp-api/src/oidc/**`. Une recommandation accompagne chacun.

| #   | Spécification                                                                           | Moteur                                                                                                                                                                                                     | Recommandation                                                                                                                                                                                                            |
| :-- | :-------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| E1  | L'`access_token` est un JWT RFC 9068 « accepté par `/oauth/userinfo` » (3.2).           | Un jeton JWT exige une audience de resource server ; `userinfo` rejette tout jeton porteur d'une audience (`token audience prevents accessing the userinfo endpoint`). Sans audience, le jeton est opaque. | Servir `/oauth/userinfo` par une route Hono d'AuthBase qui vérifie le JWT (signature, `iss`, `aud`, `exp`, révocation du grant et de la session). Alternative : jeton opaque par défaut et JWT sur demande de `resource`. |
| E2  | `jti` de l'`access_token` est un UUIDv7 (3.2).                                          | `jti` est un identifiant aléatoire du moteur, qui sert aussi de clé de révocation.                                                                                                                         | Assouplir la spécification : « identifiant unique opaque ». `AccessTokenClaimsSchema` suit la spécification actuelle et sera aligné.                                                                                      |
| E3  | Cookies `__Host-` pour l'interaction (3.4, `SEC-06`).                                   | Le cookie de reprise a pour `Path` forcé `/oauth/authorize/<uid>` : `__Host-` lui est interdit.                                                                                                            | Nommer ce cookie avec le préfixe `__Secure-` et l'ajouter à `SEC-06`.                                                                                                                                                     |
| E4  | Une interaction par onglet n'est pas exclue.                                            | Avec `Path=/` (I2), une seconde demande d'autorisation remplace le cookie de la première.                                                                                                                  | Accepter : la première reçoit `INTERACTION_NOT_FOUND` et l'interface propose de recommencer.                                                                                                                              |
| E5  | TTL glissant d'inactivité de 14 jours et TTL absolu de 30 jours du refresh token (3.2). | `ttl.RefreshToken` fixe une durée à l'émission ; le TTL absolu se calcule à partir de l'émission initiale (`iiat`).                                                                                        | Calculer `min(iiat + 30 j, maintenant + 14 j)` dans `ttl.RefreshToken` ; couvrir par un test.                                                                                                                             |

### Sécurité et migration

- Toute modification de `apps/idp-api/src/oidc/**` passe le gate sécurité
  ([checklist](../security/security-review-checklist.md)).
- Le remplacement du moteur resterait possible sans toucher les applications clientes : elles ne
  dépendent que des endpoints standard et de `@authbase/sdk`. Il imposerait en revanche de réécrire
  l'adaptateur et les interactions, et de repasser la suite de conformité.
- Les écarts E1 à E5, une fois tranchés, donnent lieu à une révision de la spécification
  (section 10.2).
