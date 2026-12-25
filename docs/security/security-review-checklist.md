# Checklist de revue sécurité

Revue bloquante, menée par l'Architecte & Sécurité OIDC avant toute fusion d'une PR sensible
(spécification, section 10.1, règle 4). Les identifiants `S-`, `T-`, `R-`, `I-`, `D-`, `E-`
renvoient au [modèle de menaces](./threat-model.md).

## Quand l'appliquer

Une PR est sensible dès qu'elle touche l'un de ces chemins :

- `packages/crypto/**`
- `apps/idp-api/src/oidc/**`, et la route `/oauth/userinfo` où qu'elle soit placée (ADR-0001, E1)
- `apps/idp-api/src/middleware/**`
- `apps/idp-api/src/services/{auth,session,jwks,consent}*`
- `packages/sdk/src/{jwt,jwks,pkce,session}*`
- `packages/db/src/schema/**` et `packages/db/drizzle/**`

S'y ajoutent, parce qu'ils déplacent une barrière de sécurité : toute PR sur `packages/contracts/**`
qui modifie un schéma d'entrée, le catalogue d'audit, les codes d'erreur ou les règles de
validation ; tout ajout ou montée de version d'une dépendance d'exécution de `apps/idp-api`,
`packages/crypto` ou `packages/sdk` ; toute modification du workflow de CI qui retire un contrôle.

La section « Coutures entre packages » s'applique dès qu'une PR modifie un type, un format ou une
énumération qu'un autre package consomme. La section « Déploiement » s'applique à chaque mise en
production et à chaque changement d'infrastructure, pas aux PRs.

## Comment l'appliquer

1. Le relecteur lit le diff complet, pas seulement la description.
2. Il remplit la section « Toujours », puis chaque section dont le domaine est touché.
3. Chaque ligne reçoit **OK**, **KO**, **S.O.** (sans objet, avec une raison d'une ligne) ou
   **REPORTÉ** (avec la phase et la condition auxquelles la ligne sera vérifiée).
4. Une ligne **KO** bloque la fusion. Une preuve est un test nommé, une ligne de diff ou une sortie
   de commande ; « vérifié à la lecture » n'en est une que pour les lignes marquées _lecture_. Un
   constat dit s'il est **reproduit** (le cas a été exécuté) ou **déduit** (il découle de la
   lecture).
5. Un défaut qu'aucune ligne ne couvre est rapporté quand même, sous « Hors ligne existante », et
   la ligne manquante est ajoutée à ce document.
6. Le verdict, en fin de document, est copié dans la PR.

## Toujours

Les lignes A2 à A5 s'appliquent dès que la PR ajoute ou modifie une route ou un service ; pour un
package sans route, elles sont **S.O.**

| #   | Point de contrôle                                                                                                                                                                                                                                | Menaces          |
| :-- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------- |
| A1  | Aucun mot de passe, jeton, code, secret ou cookie en clair en base, dans Redis, dans les journaux, dans `audit_logs.metadata` ni dans une réponse.                                                                                               | I-03 à I-06      |
| A2  | Toute entrée (corps, requête, paramètres, en-têtes utilisés) est validée par un schéma de `@authbase/contracts` ; aucun schéma local ne le remplace.                                                                                             | T-03, T-11       |
| A3  | PKCE `S256`, `state`, `nonce` et comparaison exacte de `redirect_uri` sont préservés ; aucun chemin ne les rend facultatifs.                                                                                                                     | S-04, T-04, E-02 |
| A4  | Cookies `__Host-` (`__Secure-` pour le seul cookie de reprise), `HttpOnly`, `Secure`, `SameSite=Lax`, sans `Domain`, et protection CSRF vérifiés sur toute route ajoutée ou modifiée.                                                            | S-02, T-01, T-12 |
| A5  | Un événement du catalogue est émis pour chaque action sensible, dans la même transaction que la mutation ; l'objet écrit est celui que renvoie `parseAuditMetadata`, et son erreur n'est jamais ignorée.                                         | R-01, R-02, R-05 |
| A6  | Au moins un test négatif (attaque ou échec) couvre le changement, et il échoue si l'on retire la protection : le relecteur le vérifie en modifiant à la main chaque garde et chaque constante de sécurité touchées, puis en relançant les tests. | —                |
| A7  | Le changement ne s'écarte pas de la spécification ; sinon un ADR existe et la PR le cite. Un écart qui corrige la spécification est signalé dans la PR et régularisé par un ADR avant la fusion.                                                 | —                |
| A8  | `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm build`, `gitleaks` et `pnpm audit` sont verts ; aucun test n'est désactivé ni assoupli.                                                                                                        | I-12, E-10       |
| A9  | Aucune donnée de test ayant la forme d'un secret réel n'est commitée ; les valeurs d'exemple sont calculées ou manifestement factices.                                                                                                           | I-12             |

## Cryptographie — `packages/crypto/**`

| #   | Point de contrôle                                                                                                                                                                                                                                                                                    | Menaces          |
| :-- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------- |
| C1  | Aucun algorithme maison ; uniquement `node:crypto`, `jose`, `@node-rs/argon2` (et `otplib` en Phase 2).                                                                                                                                                                                              | —                |
| C2  | Aléa par `crypto.randomBytes` seulement : 128 bits au moins pour `state` et `nonce`, 256 bits pour jetons, codes et secrets. Aucun `Math.random`.                                                                                                                                                    | S-04, S-09       |
| C3  | Comparaison de secrets : ni la longueur ni le contenu des valeurs n'influencent la durée ; une valeur vide est refusée avant toute comparaison, par la fonction ou par son appelant. _lecture_                                                                                                       | I-10             |
| C4  | Argon2id : `memoryCost` 65536, `timeCost` 3, `parallelism` 1, `outputLen` 32, sel de 16 octets ; le plancher 19456 n'est atteint que par configuration. Le mot de passe est normalisé en NFKC, forme fixée par un test ; les paramètres relus d'un hash stocké sont bornés avant toute vérification. | S-01, I-05, D-01 |
| C5  | AES-256-GCM : IV de 12 octets unique par chiffrement, tag de 16 octets vérifié, AAD lié au contexte, enveloppe versionnée.                                                                                                                                                                           | T-06             |
| C6  | Un échec de déchiffrement ou de vérification lève une erreur ; il ne renvoie jamais une valeur par défaut.                                                                                                                                                                                           | T-06             |
| C7  | Signature JWT : `alg` pris dans la clé, jamais dans l'entrée ; liste blanche `RS256`, `ES256` ; `kid` présent dans l'en-tête.                                                                                                                                                                        | S-08             |
| C8  | Aucune clé, aucun secret, aucun message en clair dans un message d'erreur ou un journal.                                                                                                                                                                                                             | I-03             |
| C9  | Les tests couvrent les vecteurs négatifs : tag, IV, AAD ou version altérés ; hash tronqué ; paramètres Argon2 affaiblis.                                                                                                                                                                             | T-06             |
| C10 | Clés et poivres vérifiés à l'exécution, sur leur type et sur leur longueur : aucune garde ne repose sur le seul type statique de son argument.                                                                                                                                                       | S-05, I-05       |
| C11 | Clés de signature : RSA d'exposant public 65537 et de module 2048, 3072 ou 4096 bits exactement, ou P-256 ; toute autre clé est refusée, à la génération comme à la lecture.                                                                                                                         | T-07             |

## Moteur OIDC — `apps/idp-api/src/oidc/**`

| #   | Point de contrôle                                                                                                                                                                                                                                                                                                                 | Menaces          |
| :-- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------- |
| O1  | `features.devInteractions` désactivé ; enregistrement dynamique, introspection, flux implicite, device flow et CIBA désactivés.                                                                                                                                                                                                   | E-11             |
| O2  | `pkce.required` renvoie toujours vrai ; `response_types` vaut `["code"]` ; grants limités à `authorization_code` et `refresh_token`.                                                                                                                                                                                              | S-04, T-04, E-11 |
| O3  | Le document de découverte correspond à la section 3.1, champ par champ.                                                                                                                                                                                                                                                           | S-07             |
| O4  | `redirect_uri` et `post_logout_redirect_uri` comparées exactement ; en production, `findRedirectUriViolation` est appliqué sans l'exception de boucle locale.                                                                                                                                                                     | T-05, E-02       |
| O5  | Une erreur sur `client_id` ou `redirect_uri` affiche `/error` et ne redirige jamais vers l'URI reçue ; les paramètres affichés sont échappés.                                                                                                                                                                                     | E-02             |
| O6  | L'adaptateur stocke le digest SHA-256 des identifiants de jetons opaques et retire `jti` de la charge utile (ADR-0001, I3).                                                                                                                                                                                                       | I-05             |
| O7  | `authorization_code` : 60 s, usage unique, rejeu révoquant les jetons émis et journalisé `oidc.code_reuse_blocked`.                                                                                                                                                                                                               | S-04             |
| O8  | Refresh token : rotation à chaque usage, réutilisation révoquant toute la famille dans une transaction, `oidc.refresh_reuse_detected` émis ; expiration recalculée à chaque rotation, `min(émission initiale + 30 jours, maintenant + 14 jours)` (ADR-0001, E5).                                                                  | E-04, E-05       |
| O9  | `id_token.sid` et `access_token.sid` valent `sessions.id` ; une session révoquée fait échouer `prompt=none` et le rafraîchissement.                                                                                                                                                                                               | E-05             |
| O10 | Claims émis : ceux de `claimsForScopes` et rien d'autre ; `role` n'apparaît dans aucun jeton ni dans `userinfo`.                                                                                                                                                                                                                  | I-09             |
| O11 | `iss` présent dans toute réponse d'autorisation, erreurs comprises.                                                                                                                                                                                                                                                               | S-07             |
| O12 | Client `disabled` refusé sur `/oauth/authorize` et `/oauth/token` ; compte non vérifié bloqué avant l'émission du code.                                                                                                                                                                                                           | E-06, E-07       |
| O13 | Secret client vérifié par HMAC-SHA-256 poivré en temps constant ; jamais lu ni journalisé en clair.                                                                                                                                                                                                                               | S-05             |
| O14 | `interactionResult` n'est appelé qu'après vérification de la concordance entre `:uid` et le cookie d'interaction, et de la session pour le consentement.                                                                                                                                                                          | T-08, E-07       |
| O15 | `redirectTo` renvoyé au navigateur est le chemin `/oauth/authorize/<uid>`, jamais une URL reçue en entrée.                                                                                                                                                                                                                        | E-03             |
| O16 | Montée de version de `oidc-provider` : notes de version lues, suite `tests/oidc-conformance` rejouée.                                                                                                                                                                                                                             | E-10             |
| O17 | `/oauth/userinfo` (route d'AuthBase, ADR-0001, E1) : signature vérifiée avec la liste blanche `RS256`, `ES256` et l'`alg` de la clé ; `iss`, `aud` contenant `/oauth/userinfo`, `exp`, `nbf`, scope `openid` ; grant et session `sid` ni révoqués ni expirés ; `401` et `403` avec `WWW-Authenticate`, `Cache-Control: no-store`. | S-12, E-05, I-09 |
| O18 | Cookie de reprise : `__Secure-authbase_resume`, `HttpOnly`, `Secure`, `SameSite=Lax`, sans `Domain`, `Path=/oauth/authorize/<uid>` ; aucun autre cookie hors préfixe `__Host-` (ADR-0001, E3).                                                                                                                                    | T-12             |
| O19 | Une interaction remplacée par une demande plus récente du même navigateur répond `404 INTERACTION_NOT_FOUND` ; elle ne reprend jamais la demande d'une autre interaction (ADR-0001, E4).                                                                                                                                          | D-08, T-12       |

## Intergiciels — `apps/idp-api/src/middleware/**`

| #   | Point de contrôle                                                                                                                                            | Menaces           |
| :-- | :----------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------- |
| M1  | CSRF : les deux barrières sont appliquées à toute méthode `POST`, `PUT`, `PATCH`, `DELETE` de `/api/v1/*`, sans liste d'exceptions.                          | T-01, T-02        |
| M2  | `Origin` absent et `Referer` absent donnent `403 CSRF_INVALID` ; la comparaison porte sur l'origine entière, pas sur un préfixe.                             | T-01              |
| M3  | Le jeton CSRF est lié à la session ou au nonce, signé par HMAC, comparé en temps constant.                                                                   | T-01, I-10        |
| M4  | Aucune route `GET` ne modifie un état.                                                                                                                       | T-01              |
| M5  | En-têtes du tableau 6.2 posés pour chaque famille de routes, y compris sur les réponses d'erreur et les routes déléguées au moteur.                          | I-02, I-11        |
| M6  | Limitation de débit : seuils et clés du tableau 6.3, fenêtre glissante atomique, `Retry-After` et `X-RateLimit-*` renvoyés, échec fermé si Redis est absent. | S-01, D-01 à D-05 |
| M7  | L'adresse IP vient du reverse proxy de confiance ; un `X-Forwarded-For` fourni par le client est ignoré.                                                     | S-10              |
| M8  | Contrôle d'accès administrateur vérifié côté serveur à chaque requête, sur le rôle et le statut lus en base ; refus journalisé `admin.access_denied`.        | E-01, R-02        |
| M9  | Erreurs : format `ApiError`, `requestId` présent, aucune pile ni requête SQL ; une erreur de validation ne renvoie jamais la valeur rejetée.                 | I-07              |
| M10 | Masquage `pino` : tous les chemins de `SEC-14` ; un test imprime chaque champ et vérifie `[REDACTED]`.                                                       | I-03              |

## Services — `apps/idp-api/src/services/{auth,session,jwks,consent}*`

| #   | Point de contrôle                                                                                                                                                                                                                                                                                          | Menaces          |
| :-- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------- |
| V1  | Connexion : même réponse et même durée pour email inconnu, mot de passe faux et compte suspendu ; vérification Argon2id factice exécutée ; hash recalculé à la connexion réussie quand ses paramètres diffèrent de la configuration.                                                                       | I-01             |
| V2  | Inscription, mot de passe oublié, renvoi de vérification : `202` générique dans tous les cas.                                                                                                                                                                                                              | I-01             |
| V3  | Verrouillage : incrément atomique, seuils 5, 10 et 15, `423` sans recalcul du hash pendant le verrouillage.                                                                                                                                                                                                | S-01, D-01, D-02 |
| V4  | `checkPasswordPolicy` appelé à l'inscription, à la réinitialisation et au changement, avec l'email, le mot de passe courant et la liste des mots de passe compromis.                                                                                                                                       | S-01             |
| V5  | Le mot de passe est normalisé en NFKC et ne subit aucune autre transformation : ni troncature, ni nettoyage de ses espaces. La forme que juge la politique est celle qui est hachée (`FR-AUTH-02`, ADR-0003).                                                                                              | S-01             |
| V6  | Rotation de l'identifiant de session à la connexion, à la validation MFA et au changement de mot de passe ; l'ancien identifiant est invalide.                                                                                                                                                             | S-03             |
| V7  | Jeton de session : 256 bits, digest SHA-256 en base et dans Redis ; révocation effective dans les deux.                                                                                                                                                                                                    | S-02, E-05       |
| V8  | Réinitialisation et changement de mot de passe : sessions et refresh tokens révoqués comme l'exigent `FR-AUTH-07` et `FR-AUTH-08`.                                                                                                                                                                         | E-05             |
| V9  | Jetons envoyés par email : usage unique, consommation atomique, anciens jetons invalidés, jamais journalisés.                                                                                                                                                                                              | S-09             |
| V10 | Accès aux ressources d'un utilisateur filtré par l'identifiant de la session, jamais par un identifiant reçu seul.                                                                                                                                                                                         | I-08             |
| V11 | JWKS : une seule clé `active` par algorithme, transitions dans une transaction, délais de 24 h respectés, clé privée jamais renvoyée ni journalisée ; le JWK publié est dérivé de la clé privée déchiffrée et comparé à `public_jwk` au chargement, et la clé n'est pas publiée en cas d'écart (`SEC-09`). | T-07, D-07       |
| V12 | Consentement : scopes approuvés inclus dans les scopes demandés et dans `allowed_scopes` ; règle first-party vérifiée sur le client fusionné.                                                                                                                                                              | T-08, E-08       |
| V13 | Révocation d'un consentement ou d'une session : refresh tokens révoqués, `Grant` supprimé, événement émis.                                                                                                                                                                                                 | E-05             |
| V14 | Aucune erreur du pilote de base de données n'est journalisée telle quelle : seuls son code, sa contrainte et sa table le sont (`SEC-14`).                                                                                                                                                                  | I-03, I-07       |
| V15 | La purge des sessions expirées ne supprime pas une session qu'un refresh token non révoqué et non expiré référence encore.                                                                                                                                                                                 | E-05             |

## SDK — `packages/sdk/src/{jwt,jwks,pkce,session}*`

| #   | Point de contrôle                                                                                                                                      | Menaces    |
| :-- | :----------------------------------------------------------------------------------------------------------------------------------------------------- | :--------- |
| K1  | `code_verifier` de 256 bits, `code_challenge_method` toujours `S256`.                                                                                  | S-04       |
| K2  | `state` et `nonce` de 128 bits au moins, dans un cookie `HttpOnly` chiffré (AES-256-GCM, 600 s), supprimé au callback ; comparaison en temps constant. | T-02, S-08 |
| K3  | Validation de l'`id_token` : signature, liste blanche d'algorithmes, `iss`, `aud`, `exp`, `iat`, `nonce`, `at_hash` s'il est présent.                  | S-08       |
| K4  | `iss` de la réponse d'autorisation comparé à l'émetteur configuré avant tout échange du code.                                                          | S-07       |
| K5  | JWKS : une seule récupération sur `kid` inconnu, protégée par le délai `jwksCooldownMs` ; `jwks_uri` vient de la découverte, jamais d'un jeton.        | D-07       |
| K6  | Session locale dans un cookie chiffré, `HttpOnly`, `SameSite=Lax` ; aucun jeton dans `localStorage` ni `sessionStorage`.                               | S-02       |
| K7  | `verifyLogoutToken` : `typ`, `iss`, `aud`, `exp`, `events`, `sid` ou `sub`, rejet de tout jeton portant `nonce`.                                       | S-11       |
| K8  | Dépendances d'exécution limitées à `jose` et `zod`.                                                                                                    | E-10       |

## Schéma de données — `packages/db/src/schema/**`

| #   | Point de contrôle                                                                                                                                                                                                                                                                                | Menaces    |
| :-- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------- |
| B1  | Aucune colonne ne contient un secret en clair ; chaque colonne de digest ou de chiffré a un `CHECK` de format, que ne satisfait ni un jeton brut, ni un secret client, ni un JWK (ADR-0003).                                                                                                     | I-05       |
| B2  | Contraintes de la section 5 présentes : `CHECK (code_challenge_method = 'S256')`, `CHECK (require_pkce = true)`, index partiel unique de la clé `active`, liste blanche de `public_jwk`, unicités. Chaque `CHECK` a un test négatif, dont un avec `NULL` quand la colonne ou le tableau l'admet. | T-04, T-07 |
| B3  | `audit_logs` en ajout seul : aucune clé étrangère n'en part ; aucune requête `UPDATE` ni `DELETE` dans le code ; à partir de la Phase 1, un déclencheur `BEFORE UPDATE OR DELETE` lève une erreur. Le rôle restreint se vérifie au déploiement (L1).                                             | T-09       |
| B4  | Migration additive, rejouable sur base vierge (`migrate`, `seed`, `reset`) ; aucune perte de données sans ADR.                                                                                                                                                                                   | —          |
| B5  | Le jeu de données de développement ne contient aucun secret réutilisable en production.                                                                                                                                                                                                          | I-12       |

## Coutures entre packages

Quatre des constats de la revue de la Phase 0 se trouvaient entre deux packages, chacun correct pris
seul (ADR-0003).

| #   | Point de contrôle                                                                                                                                                                                                              | Menaces    |
| :-- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------- |
| J1  | Le type que produit un package est assignable, sans assertion ni conversion, à la colonne ou à l'entrée du package qui le reçoit ; le mauvais chemin (un JWK privé désérialisé dans `public_jwk`) ne compile pas.              | T-07, I-05 |
| J2  | La politique de mot de passe et le hachage appliquent la même normalisation à la même chaîne.                                                                                                                                  | S-01       |
| J3  | La précision des horodatages en base est celle de la clé de tri des curseurs de pagination (milliseconde) : aucune ligne n'est sautée entre deux pages.                                                                        | R-01       |
| J4  | Les énumérations partagées (rôles, statuts, types de client, grants, algorithmes, issues d'audit, motifs de révocation) sont identiques dans `@authbase/contracts` et dans `@authbase/db`, ce qu'un test ou un script vérifie. | —          |
| J5  | Les formats que produit `@authbase/crypto` (digests, enveloppes, `kid`, `client_id`, `client_secret`) sont acceptés par les `CHECK` de `@authbase/db` et par les schémas de `@authbase/contracts`, et eux seuls.               | I-05       |
| J6  | Rien ne lie deux valeurs par convention seule : la version écrite dans une enveloppe égale `encryption_key_version`, le `kid` d'un JWK égale celui de sa ligne.                                                                | T-06, T-07 |

## Contrats — `packages/contracts/**`

| #   | Point de contrôle                                                                                                                                                                                             | Menaces    |
| :-- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :--------- |
| N1  | Tout objet d'entrée est `z.strictObject` ; le test de rigueur à toute profondeur passe sans exception ajoutée.                                                                                                | T-03       |
| N2  | Un schéma de métadonnées d'audit n'ajoute aucune propriété au nom de secret ; une propriété alimentée hors d'AuthBase accepte toute chaîne, la caviarde et la borne, sans jamais la refuser pour son contenu. | I-04, R-05 |
| N3  | Aucun schéma de réponse n'expose un digest, une clé privée ou un secret en dehors des deux réponses à affichage unique.                                                                                       | I-06       |
| N4  | Codes d'erreur, statuts et noms d'événements identiques à la spécification ; tout ajout passe par une révision de celle-ci.                                                                                   | —          |
| N5  | `openapi.json` régénéré sans avertissement ; l'entrée racine n'importe que `zod`.                                                                                                                             | —          |
| N6  | Les règles de mot de passe et d'URI ne sont pas assouplies ; la politique de mot de passe porte sur la forme NFKC ; les cas de rejet des tests sont conservés.                                                | T-05, S-01 |

## Déploiement

| #   | Point de contrôle                                                                                                                        | Menaces |
| :-- | :--------------------------------------------------------------------------------------------------------------------------------------- | :------ |
| L1  | L'application se connecte à PostgreSQL avec un rôle qui n'a que `INSERT, SELECT` sur `audit_logs` et qui n'en est pas propriétaire.      | T-09    |
| L2  | Le reverse proxy est le seul point d'entrée de `apps/idp-api` et de `apps/web` ; il écrase les en-têtes `X-Forwarded-*` reçus du client. | S-10    |

## Verdict

```text
Revue sécurité — PR #<numéro> — <date>
Relecteur : Architecte & Sécurité OIDC
Sections appliquées : Toujours, <…>
Lignes KO : <aucune | liste avec la correction attendue, et « reproduit » ou « déduit »>
Hors ligne existante : <aucun | défauts qu'aucune ligne ne couvre>
Lignes REPORTÉES : <aucune | liste avec la phase et la condition>
Lignes S.O. : <liste avec la raison>
Menaces nouvelles ou modifiées : <aucune | identifiants ajoutés au modèle de menaces>
Décision : APPROUVÉE | CHANGEMENTS DEMANDÉS
```
