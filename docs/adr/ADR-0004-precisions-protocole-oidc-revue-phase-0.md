# ADR-0004 — Précisions du protocole OIDC : audience, erreurs d'autorisation, interaction interrompue, garde de reprise

| Champ         | Valeur                                                                                                                                                                                                                                                                                                                                       |
| :------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Statut        | Accepté par l'Architecte & Sécurité OIDC (spécification, section 10.2) ; aucune décision figée `DEC-01` à `DEC-04` n'est touchée. E10 corrige la borne du risque accepté avec E3. A31 aligne le moteur sur la spécification pour `openid` et `response_mode=fragment` : décidé par Régis KIKI le 25 décembre 2026.                           |
| Date          | 25 décembre 2026                                                                                                                                                                                                                                                                                                                             |
| Auteur        | Architecte & Sécurité OIDC                                                                                                                                                                                                                                                                                                                   |
| Concerne      | `apps/idp-api`, `apps/web`, `packages/contracts`, `packages/sdk`                                                                                                                                                                                                                                                                             |
| Version lue   | `oidc-provider` 9.16.3 (sources du paquet npm, et exécution du moteur)                                                                                                                                                                                                                                                                       |
| Spécification | Amendements A13 à A22, à appliquer à la version 1.1.0 avec ceux de l'[ADR-0003](./ADR-0003-durcissement-schema-et-invariants-revue-phase-0.md) ; révision `MINOR`. Amendement A31 ([révision pré-Phase 1](#révision-du-25-décembre-2026--openid-et-response_mode)), à appliquer à la version 1.6.0, soit 1.7.0 avec A29 et A30 de l'ADR-0003 |
| Prolonge      | [ADR-0001](./ADR-0001-moteur-oidc-node-oidc-provider.md) : écarts E6 à E10, à la suite de E1 à E5                                                                                                                                                                                                                                            |

## Contexte

La version 1.1.0 de la spécification a tranché cinq écarts avec le moteur OIDC (ADR-0001, E1 à E5).
Quatre points y restent ambigus, et la relecture de la menace T-12 en a ajouté un cinquième :

1. l'audience de l'`access_token` : « `aud` doit contenir `/oauth/userinfo` » ne dit ni s'il s'agit
   du chemin ou de l'URL absolue, ni si `aud` est une liste ;
2. l'écran à afficher quand une interaction est remplacée (E4) : `FR-OIDC-02` ne décrit que
   `INTERACTION_EXPIRED` ;
3. les erreurs de `/oauth/authorize` : la section 3.1 en donne une liste fermée que le moteur ne
   respecte pas ;
4. la propriété `error` de l'événement d'audit `oidc.authorize_denied`, fermée sur cette même
   liste ;
5. le cookie de reprise (E3) : la contre-mesure écrite pour T-12 ne tient pas.

Chaque point a été vérifié dans les sources du moteur, puis en l'exécutant. Pour l'audience et les
erreurs, la configuration était celle de l'ADR-0001 (décision 5) : `responseTypes` limité à `code`,
PKCE exigé, `features.userinfo` et `devInteractions` désactivés, `cookies.short.path = '/'`. Pour la
reprise, celle du moteur par défaut, avec `devInteractions` désactivé et `cookies.short.path = '/'`.
Conditions communes : adaptateur en mémoire, HTTP sur `localhost`, noms de cookies sans préfixe,
cookies d'un navigateur simulés par le script d'essai.

### Constats

| #   | Constat                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Preuve                                                          |
| :-- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :-------------------------------------------------------------- |
| 1   | Le moteur n'émet un `access_token` JWT que pour un serveur de ressources, et pour une seule audience : `setAudience` refuse une liste de plus d'une valeur (`only a single audience value is supported`). Un indicateur de ressource doit être une URI absolue sans fragment, sinon `invalid_target`.                                                                                                                                                                                                   | Lecture : `models/token_helpers.js`, `shared/check_resource.js` |
| 2   | Avec `features.resourceIndicators` activé et `defaultResource` renvoyant `<issuer>/oauth/userinfo`, le jeton émis a pour en-tête `typ: at+jwt` et pour `aud` cette chaîne, à l'émission comme après un rafraîchissement (`useGrantedResource`). Une autre valeur de `resource` donne `invalid_target`.                                                                                                                                                                                                  | Exécuté                                                         |
| 3   | Le jeton ne porte par défaut ni `sid`, ni `amr`, ni `nbf` : ils s'ajoutent par `extraTokenClaims`, dont le résultat est fusionné dans la charge utile.                                                                                                                                                                                                                                                                                                                                                  | Exécuté                                                         |
| 4   | Le `Grant` doit porter les scopes de la ressource (`grant.addResourceScope`) en plus des scopes OIDC. Sans eux, le contrôle `rs_scopes_missing` du moteur redemande une interaction à la reprise et aucun code n'est émis.                                                                                                                                                                                                                                                                              | Exécuté ; cause lue dans `prompts/consent.js`                   |
| 5   | Codes `error` répondus par `/oauth/authorize` : voir le tableau suivant. `unauthorized_client` n'est jamais levé par le moteur à cet endpoint (seulement dans `actions/token.js`).                                                                                                                                                                                                                                                                                                                      | Exécuté pour chaque ligne du tableau, sauf mention ; lecture    |
| 6   | Quand une `redirect_uri` non enregistrée accompagne une autre faute, le moteur émet deux fois l'événement `authorization.error` (la faute d'origine, puis `invalid_redirect_uri`) et répond la seconde.                                                                                                                                                                                                                                                                                                 | Exécuté                                                         |
| 7   | Un client introuvable pour le moteur (`Client.find` sans résultat) reçoit `invalid_client` sur la page `/error` à `/oauth/authorize`, et `401 invalid_client` à `/oauth/token`. Faire répondre `unauthorized_client` à `/oauth/authorize` demande de lever l'erreur dans la recherche du client, ce qui change aussi la réponse de `/oauth/token` en `400 unauthorized_client`.                                                                                                                         | Exécuté                                                         |
| 8   | `parseAuditMetadata('oidc.authorize_denied', { error })` de `@authbase/contracts` (tête `36152f3`) lève une erreur pour sept des codes que le moteur répond : `invalid_client`, `invalid_redirect_uri`, `invalid_target`, `unsupported_response_mode`, `request_not_supported`, `request_uri_not_supported`, `registration_not_supported`.                                                                                                                                                              | Exécuté                                                         |
| 9   | À la reprise `/oauth/authorize/<uid>`, le moteur lit le cookie de reprise, charge l'interaction que désigne **sa valeur** et la termine. Il ne compare cette valeur ni à l'`uid` du chemin, ni au cookie d'interaction. Le seul lien avec la session (`interaction.session.uid`) n'existe que si l'interaction a commencé avec une session.                                                                                                                                                             | Lecture : `actions/authorization/resume.js` ; exécuté           |
| 10  | Conséquence du constat 9 : avec le cookie de reprise d'une interaction que l'attaquant a menée jusqu'à la connexion sous son propre compte, le navigateur de la victime qui suit un lien vers `/oauth/authorize/<uid>` reçoit une session IdP **au nom de l'attaquant**. La demande d'autorisation que la victime lance ensuite depuis une application cliente aboutit sans écran, au nom de l'attaquant, et sa réponse porte le `state` de la victime : l'application n'a aucune raison de la refuser. | Exécuté                                                         |
| 11  | Le cookie d'interaction est encore présent, et vaut l'`uid` du chemin, à chaque reprise légitime : connexion seule, connexion puis consentement (deux interactions successives), refus.                                                                                                                                                                                                                                                                                                                 | Exécuté                                                         |
| 12  | Le moteur laisse passer une demande dont `scope` ne contient pas `openid` et ignore un scope inconnu sans répondre `invalid_scope`.                                                                                                                                                                                                                                                                                                                                                                     | Exécuté                                                         |

Codes répondus par `/oauth/authorize` (constat 5) :

| Cas                                                                                                                                                                | Réponse                  | Code                                                                               |
| :----------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------- | :--------------------------------------------------------------------------------- |
| `client_id` absent ou dupliqué ; `redirect_uri` absente pour un client qui en a plusieurs                                                                          | Page `/error`            | `invalid_request`                                                                  |
| `client_id` inconnu                                                                                                                                                | Page `/error`            | `invalid_client`                                                                   |
| `redirect_uri` non enregistrée, seule ou avec une autre faute                                                                                                      | Page `/error`            | `invalid_redirect_uri`                                                             |
| Reprise `/oauth/authorize/<uid>` sans cookie de reprise, ou d'une interaction inconnue                                                                             | Page `/error`            | `invalid_request`                                                                  |
| `response_type` absent ; PKCE absent, `plain` ou trop court ; `prompt` inconnu, `select_account` ou `none` combiné ; `max_age` invalide ; `id_token_hint` invalide | Redirection              | `invalid_request`                                                                  |
| `response_type=token`, `response_type=code id_token`                                                                                                               | Redirection, en fragment | `unsupported_response_type`                                                        |
| `response_mode` inconnu ou non activé                                                                                                                              | Redirection              | `unsupported_response_mode`                                                        |
| Scope non autorisé pour le client                                                                                                                                  | Redirection              | `invalid_scope`                                                                    |
| `resource` autre que la valeur attendue, ou relative                                                                                                               | Redirection              | `invalid_target`                                                                   |
| `prompt=none` sans session, ou avec `max_age` dépassé                                                                                                              | Redirection              | `login_required`                                                                   |
| `prompt=none` avec session, sans consentement                                                                                                                      | Redirection              | `consent_required`                                                                 |
| `prompt=none` et interaction requise pour une autre raison                                                                                                         | Redirection              | `interaction_required` (lecture)                                                   |
| Paramètre `request`, `request_uri`, `registration`                                                                                                                 | Redirection              | `request_not_supported`, `request_uri_not_supported`, `registration_not_supported` |
| Interaction terminée par un refus                                                                                                                                  | Redirection              | `access_denied`                                                                    |
| Exception interne                                                                                                                                                  | Selon le cas             | `server_error` (lecture)                                                           |

Toute réponse redirigée porte `state` et `iss`. Le moteur répond le code que lui donne le résultat
d'une interaction : AuthBase ne termine une interaction en erreur qu'avec `access_denied`.

## Options étudiées

### Audience de l'`access_token` (E6)

| Option                                                 | Effet                                                                                                                                                                                                                                            |
| :----------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. `aud` = URL absolue de `userinfo`, une seule chaîne | Ce que le moteur émet sans modification (constat 2). Égale à `userinfo_endpoint`, donc calculable par tout client. Toutes les applications reçoivent la même audience : une API qui vérifie le jeton hors ligne doit aussi vérifier `client_id`. |
| B. `aud` = liste `[client_id, URL de userinfo]`        | Ce que laisse entendre la section 3.2. Le moteur refuse une liste (constat 1) : il faudrait réécrire la charge utile après lui, dans un format qu'il ne connaît pas.                                                                             |
| C. `aud` = `client_id`                                 | Possible par l'option `audience` d'un serveur de ressources. Le contrôle de `userinfo` deviendrait « `aud` égale `client_id` », qui ne restreint rien : la RFC 9068 demande que `aud` désigne le serveur de ressources.                          |
| D. Chemin littéral `/oauth/userinfo`                   | Refusé par le moteur : un indicateur de ressource est une URI absolue (constat 1).                                                                                                                                                               |
| E. Comparaison par inclusion (« contient »)            | `https://evil.example/oauth/userinfo` contient `/oauth/userinfo`. Une comparaison d'audience est une égalité.                                                                                                                                    |

### Erreurs de `/oauth/authorize` (E8) et leur trace d'audit (E9)

| Option                                                                      | Effet                                                                                                                                                                                                                                               |
| :-------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. Réécrire les codes du moteur vers la liste de la section 3.1             | Du code AuthBase modifie les réponses d'un moteur certifié ; `unsupported_response_mode`, `invalid_target`, `request_not_supported` sont des codes enregistrés que les clients savent lire, et la correspondance vers neuf codes serait arbitraire. |
| B. Répondre les codes du moteur, et écrire leur liste dans la spécification | La spécification décrit ce qui est répondu. La liste se revérifie à chaque montée de version du moteur.                                                                                                                                             |
| C. Audit : propriété `error` tolérante (toute chaîne, caviardée et bornée)  | Plus de `500`, mais plus de liste : les filtres et les alertes sur `error` perdent leur typage, et un code inattendu passe inaperçu.                                                                                                                |
| D. Audit : liste fermée égale à la liste répondue, sans valeur de repli     | Un code que la liste n'a pas prévu lève une erreur à l'écriture : l'appelant choisit sa requête, donc le code, et obtient un `500` sans événement (constat 8).                                                                                      |
| E. Audit : liste fermée égale à la liste répondue, plus une valeur de repli | Le type reste fermé, l'écriture est totale, et un code inattendu se voit : il est enregistré `other` et signalé.                                                                                                                                    |
| F. Client désactivé : `unauthorized_client`, comme l'écrit `FR-ADM-04`      | Demande du code AuthBase dans la recherche du client du moteur, dépendant de la route pour ne pas changer la réponse de `/oauth/token` (constat 7).                                                                                                 |
| G. Client désactivé : absent pour le moteur                                 | `invalid_client` sur la page `/error`, sans redirection vers l'application désactivée, et `401 invalid_client` à `/oauth/token`, ce que la spécification demande déjà. Un client désactivé ne se distingue plus d'un client inconnu.                |

### Interaction interrompue (E7)

| Option                                                        | Effet                                                                                                                                                                                                    |
| :------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. Deux écrans, un par code                                   | `INTERACTION_NOT_FOUND` recouvre trois causes (identifiant inconnu, cookie non concordant, interaction remplacée) que l'interface ne sait pas distinguer et dont la différence n'aide pas l'utilisateur. |
| B. Un écran unique pour `410` et `404`                        | Un seul message, une seule consigne : revenir à l'application et recommencer.                                                                                                                            |
| C. Rediriger vers l'interaction la plus récente du navigateur | L'utilisateur qui croyait se connecter à une application en autoriserait une autre. C'est ce que E4 interdit.                                                                                            |

### Cookie de reprise (E10)

| Option                                                                         | Effet                                                                                                                                                                                                              |
| :----------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. S'en remettre au `state` de l'application cliente et à l'infrastructure     | Le `state` protège l'application, pas la session IdP : la victime garde une session au nom de l'attaquant, et sa demande suivante aboutit (constat 10). La protection repose alors entièrement sur l'hypothèse H9. |
| B. Vérifier, avant le moteur, le cookie d'interaction contre l'`uid` du chemin | Le cookie d'interaction porte le préfixe `__Host-` : un sous-domaine frère ne peut pas le poser. La reprise hérite de cette garantie. Le cookie est présent à chaque reprise légitime (constat 11).                |
| C. Modifier le chemin du cookie de reprise                                     | Le moteur l'impose (ADR-0001, E3).                                                                                                                                                                                 |

## Décision

### E6 — Audience de l'`access_token`

1. `aud` est **une seule chaîne**, jamais une liste : `AUTHBASE_ISSUER` (sans barre oblique finale)
   suivi de `/oauth/userinfo`, c'est-à-dire la valeur de `userinfo_endpoint` du document de
   découverte. Le `client_id` n'y figure pas : il est dans le claim `client_id`.
2. Le moteur l'émet par `features.resourceIndicators` : `defaultResource` renvoie cette URL,
   `getResourceServerInfo` n'accepte qu'elle (`accessTokenFormat: 'jwt'`), `useGrantedResource`
   renvoie vrai. Un paramètre `resource` d'une autre valeur est refusé (`invalid_target`).
3. `/oauth/userinfo` exige que `aud` soit une chaîne **strictement égale** à cette URL, comparée
   caractère par caractère, sans normalisation d'URL ni recherche de sous-chaîne. Un jeton dont
   `aud` est une liste est refusé : AuthBase n'en émet pas.
4. `verifyAccessToken` du SDK attend par défaut `userinfo_endpoint` pour audience et exige que le
   claim `client_id` soit celui de l'application. Sans ce second contrôle, l'API d'une application
   accepterait le jeton émis pour une autre, puisque toutes reçoivent la même audience.
5. Une audience propre à l'API d'une application cliente (RFC 8707) n'existe pas en Phases 1 et 2.
   L'ouvrir demandera un ADR : elle crée des jetons que `/oauth/userinfo` doit refuser.

### E7 — Écran d'une interaction interrompue

Un écran unique répond à `410 INTERACTION_EXPIRED` et à `404 INTERACTION_NOT_FOUND`. Il s'affiche à
la place du formulaire de `/login`, `/consent` et `/mfa`, sans formulaire ni soumission possible. Il
n'affiche ni nom, ni logo, ni domaine d'application : le contexte de l'interaction n'est plus
lisible, et il n'est jamais reconstruit à partir de l'URL. Il ne porte aucun lien construit à partir
d'un paramètre de la requête et ne reprend jamais une autre interaction. Les valeurs saisies sont
abandonnées.

Côté serveur, la concordance entre `:uid` et le cookie d'interaction est vérifiée avant toute
vérification d'identifiants : une soumission sur une interaction remplacée ne vérifie aucun mot de
passe, ne compte aucun échec de connexion et ne crée aucune session.

### E8 — Erreurs de `/oauth/authorize`

AuthBase répond les codes du moteur, sans les réécrire. La section 3.1 en donne la liste, en deux
groupes (amendement A15). Un client `disabled` est absent pour le moteur : il reçoit `invalid_client`
sur la page `/error`, sans redirection (amendement A14). `unauthorized_client` quitte la liste de cet
endpoint : rien ne l'y émet. AuthBase ne termine une interaction en erreur qu'avec `access_denied`.

La liste est celle de la version 9.16.3 du moteur sous la configuration de l'ADR-0001. Elle est
revérifiée à chaque montée de version ([checklist](../security/security-review-checklist.md), O16).

### E9 — `oidc.authorize_denied.error`

1. La propriété reste une **liste fermée** : les quinze codes de l'amendement A15, plus la valeur de
   repli `other`.
2. Le serveur y enregistre le code `error` de la réponse envoyée. Quand le moteur émet deux
   événements pour une même requête (constat 6), c'est le dernier.
3. L'écriture est totale : une chaîne hors liste est enregistrée `other`, jamais refusée. Le code
   d'origine est alors écrit dans le journal applicatif au niveau `warn`, avec le `requestId`, s'il
   a la forme d'un code OAuth (`^[a-z_]{1,64}$`) ; `other` en production est une alerte, et la liste
   se complète par une révision de la spécification.
4. Une valeur qui n'est pas une chaîne reste un défaut du code appelant et lève une erreur.
5. `audit_logs.client_id` vaut `NULL` quand le `client_id` reçu ne désigne aucun client enregistré
   (ADR-0003, A8).

### E10 — Garde de la reprise

Avant de déléguer `/oauth/authorize/<uid>` au moteur, `apps/idp-api` vérifie que le cookie
d'interaction vaut `<uid>`, et que le cookie de reprise est présent et que chacune de ses
occurrences vaut `<uid>`. Sinon la requête n'atteint pas le moteur : page `/error`, code
`invalid_request`, aucune session créée ni modifiée.

La garde reporte sur la reprise la garantie du préfixe `__Host-` du cookie d'interaction.
L'hypothèse H9 du modèle de menaces (aucun sous-domaine frère confié à un tiers) devient une défense
en profondeur : sans elle, un attaquant peut encore faire échouer la connexion de la victime, plus
la détourner. En développement HTTP, où aucun préfixe ne s'applique, la garde ne protège pas d'un
autre service du même hôte.

### Contraintes d'intégration ajoutées, à la suite de I1 à I11

| #   | Constat                                                                      | Conséquence pour l'implémentation                                                                                                        | Vérification                                                                                          |
| :-- | :--------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------- |
| I12 | Le jeton ne porte ni `sid`, ni `amr`, ni `nbf` par défaut (constat 3).       | Les ajouter par `extraTokenClaims` : `sid` vaut `sessions.id`, `nbf` vaut `iat`.                                                         | Test : les claims obligatoires de la section 3.2 sont présents dans un jeton émis.                    |
| I13 | Le `Grant` doit porter les scopes de la ressource (constat 4).               | À chaque création ou mise à jour du `Grant`, appeler `addResourceScope` avec l'URL de `userinfo` et les mêmes scopes que `addOIDCScope`. | Test d'intégration : le parcours de consentement émet un code ; `access_token.scope` est rempli.      |
| I14 | `authorization.error` peut être émis deux fois pour une requête (constat 6). | Un seul événement d'audit par requête, avec le code répondu.                                                                             | Test : `redirect_uri` non enregistrée et `response_type=token`, un événement, `invalid_redirect_uri`. |
| I15 | Le moteur ne lie pas le cookie de reprise à l'`uid` du chemin (constat 9).   | Garde E10, posée dans Hono avant la délégation au moteur.                                                                                | Tests de la ligne O18 de la checklist.                                                                |

## Amendements à la spécification

Numérotés à la suite de ceux de l'ADR-0003 et rédigés pour être appliqués tels quels à la version
1.1.0, dans cet ordre. A19 dépend de A15 ; les autres sont indépendants entre eux et de l'ADR-0003,
sauf la colonne `client_id` citée par E9, qui suit A8.

### A13 — Section 2.2, `FR-OIDC-02` (E7)

Remplacer « Si l'interaction `uid` est expirée ou invalide → écran dédié `INTERACTION_EXPIRED` sans
possibilité de soumission. » par :

> Si l'API répond `410 INTERACTION_EXPIRED` ou `404 INTERACTION_NOT_FOUND` (interaction expirée, inconnue, ou remplacée par une demande plus récente du même navigateur, section 3.4) → écran unique « Demande de connexion interrompue », sans formulaire ni possibilité de soumission (section 7.2).

### A14 — Section 2.5, `FR-ADM-04` (E8)

Remplacer « un client `disabled` échoue immédiatement sur `/oauth/authorize`
(`unauthorized_client`) et `/oauth/token` (`invalid_client`) » par :

> un client `disabled` échoue immédiatement sur `/oauth/authorize` (page `/error`, `invalid_client`, sans redirection vers sa `redirect_uri`) et sur `/oauth/token` (`invalid_client`) : pour le moteur OIDC, il n'existe pas

### A15 — Section 3.1, ligne `/oauth/authorize`, colonne « Codes d'erreur RFC exacts » (E8)

Remplacer le contenu de la cellule par :

> **Erreurs sans redirection** (page `/error` ; jamais de redirection vers la `redirect_uri` reçue) : `invalid_request` (`client_id` absent ou dupliqué, `redirect_uri` absente pour un client qui en a plusieurs, reprise `/oauth/authorize/<uid>` refusée), `invalid_client` (`client_id` inconnu ou client `disabled`), `invalid_redirect_uri` (`redirect_uri` non enregistrée), `server_error`. **Erreurs redirigées** vers `redirect_uri` avec `state` & `iss` : `invalid_request`, `access_denied`, `unsupported_response_type`, `unsupported_response_mode`, `invalid_scope`, `invalid_target`, `login_required`, `consent_required`, `interaction_required`, `request_not_supported`, `request_uri_not_supported`, `registration_not_supported`, `server_error`. Ce sont les codes de `node-oidc-provider`, répondus sans réécriture (ADR-0004, E8) ; AuthBase ne termine une interaction en erreur qu'avec `access_denied`.

### A16 — Section 3.1, ligne `/oauth/userinfo` (E6)

Remplacer la phrase « La route **DOIT** vérifier la signature du JWT (liste blanche
`RS256`/`ES256`), `iss`, `aud` (doit contenir `/oauth/userinfo`), `exp`/`nbf`, la présence du scope
`openid`, puis que le grant et la session `sid` ne sont ni révoqués ni expirés. » par :

> La route **DOIT** vérifier l'en-tête `typ` (`at+jwt`), la signature du JWT (liste blanche `RS256`/`ES256` ; clé choisie par `kid` parmi les clés `active` et `verify_only` d'AuthBase, `alg` pris dans la clé), `iss`, `aud` (chaîne strictement égale à `AUTHBASE_ISSUER` suivi de `/oauth/userinfo` ; une liste est refusée), `exp`/`nbf`, la présence du scope `openid`, puis, dans les données d'AuthBase et non dans les claims, que le compte et le client sont `active` et que le grant et la session `sid` ne sont ni révoqués ni expirés. Le jeton n'est lu que dans l'en-tête `Authorization`.

### A17 — Section 3.2, ligne `access_token` (E6)

Remplacer « `aud` (`client_id` ou resource URI + `/oauth/userinfo`) » par :

> `aud` (une seule chaîne, jamais une liste : `AUTHBASE_ISSUER` suivi de `/oauth/userinfo`, soit la valeur de `userinfo_endpoint` ; ADR-0004, E6)

Dans la dernière colonne, après « Vérifiable hors-ligne par les APIs clientes via JWKS et accepté
par `/oauth/userinfo`. », ajouter :

> Toutes les applications clientes reçoivent la même audience : une API qui vérifie ce jeton hors ligne **DOIT** aussi vérifier que le claim `client_id` est celui de son application (`verifyAccessToken`, section 8.1).

### A18 — Section 3.4 (E6, E7, E10)

À l'étape 5, remplacer « crée/met à jour le `Grant` OIDC (`grant.addOIDCScope(...)`) » par :

> crée/met à jour le `Grant` OIDC (`grant.addOIDCScope(...)`, et `grant.addResourceScope(...)` avec l'URL de `/oauth/userinfo` et les mêmes scopes, sans quoi le moteur redemande l'interaction)

Remplacer la puce « **Cookie de reprise (E3)** » par :

> - **Cookie de reprise (E3)** : en plus de `__Host-authbase_interaction`, le moteur pose un cookie de reprise dont le `Path` est imposé à `/oauth/authorize/<uid>`. Le préfixe `__Host-` exigeant `Path=/`, ce cookie est nommé `__Secure-authbase_resume` (voir `SEC-06`). Le moteur termine l'interaction que désigne la valeur de ce cookie, sans la comparer à l'`uid` du chemin. Avant de lui déléguer `/oauth/authorize/<uid>`, `apps/idp-api` **DOIT** donc vérifier que le cookie `__Host-authbase_interaction` vaut `<uid>`, et que le cookie de reprise est présent et que chacune de ses occurrences vaut `<uid>` ; sinon la requête n'atteint pas le moteur et reçoit la page `/error` (`invalid_request`), sans qu'aucune session soit créée ni modifiée (ADR-0004, E10).

Remplacer la dernière phrase de la puce « **Une interaction à la fois par navigateur (E4)** »
(« La première interaction reçoit alors `404 INTERACTION_NOT_FOUND` et `apps/web` **DOIT** proposer
de recommencer la connexion depuis l'application cliente. ») par :

> La première interaction reçoit alors `404 INTERACTION_NOT_FOUND` et `apps/web` **DOIT** afficher l'écran « Demande de connexion interrompue » (section 7.2), qui propose de recommencer la connexion depuis l'application cliente. Sur chaque endpoint d'interaction, la concordance entre `:uid` et le cookie d'interaction est vérifiée avant toute vérification d'identifiants : une soumission sur une interaction remplacée ne vérifie aucun mot de passe, ne compte aucun échec de connexion et ne crée aucune session.

### A19 — Section 4.4, événement `oidc.authorize_denied` (E9)

Remplacer la ligne par :

```markdown
| `oidc.authorize_denied` | Refus utilisateur ou erreur OIDC | `{ error, scopes? }` où `error` est le code `error` de la réponse d'autorisation envoyée, pris dans la liste de la section 3.1 (`/oauth/authorize`), ou `other` si ce code n'y figure pas |
```

### A20 — Section 6.1, `SEC-06` (E10)

Après la parenthèse qui décrit `__Secure-authbase_resume`, ajouter :

> Ce cookie n'étant pas protégé contre un sous-domaine frère, la reprise `/oauth/authorize/<uid>` n'est déléguée au moteur que si le cookie `__Host-authbase_interaction` vaut `<uid>` (section 3.4).

### A21 — Section 7.2, nouvel écran (E7)

Ajouter à la liste :

> 6. **Écran « Demande de connexion interrompue »** :
>    - Affiché à la place du formulaire de `/login`, `/consent` et `/mfa` quand `GET /api/v1/interactions/:uid` ou une soumission répond `410 INTERACTION_EXPIRED` ou `404 INTERACTION_NOT_FOUND`. Même écran et même texte pour les deux codes.
>    - Contenu : un titre, une phrase indiquant que la demande a expiré ou a été remplacée par une demande plus récente ouverte dans ce navigateur, et la consigne de revenir à l'application et de recommencer la connexion.
>    - Aucun formulaire, aucune soumission possible, ni nom, ni logo, ni domaine d'application. Aucun lien ni redirection construits à partir d'un paramètre de la requête (`interaction`, `returnTo`, `redirect_uri`).
>    - Les valeurs saisies (email, mot de passe, code) sont effacées ; elles ne sont jamais soumises à une autre interaction, et l'écran ne reprend jamais l'interaction la plus récente du navigateur.

### A22 — Section 8.1, exigence 2 « Validation JWT stricte (`jose`) » (E6)

Remplacer « `aud` exact (`clientId` pour `id_token` et `logout_token`) » par :

> `aud` exact (`clientId` pour `id_token` et `logout_token` ; pour l'`access_token`, `expectedAudience` ou, par défaut, `userinfo_endpoint`, et claim `client_id` égal à `clientId`)

## Conséquences

### Pour `@authbase/contracts`

| Élément                               | Changement                                                                                                                                                                                                                                                                                                                                                                                            |
| :------------------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AccessTokenClaimsSchema.aud`         | Une chaîne non vide, plus d'union avec une liste. Le commentaire du schéma cite l'égalité avec `userinfo_endpoint`, plus « `aud` holds `/oauth/userinfo` ».                                                                                                                                                                                                                                           |
| `AUTHORIZE_ERRORS`                    | Les quinze codes de A15 : `invalid_request`, `invalid_client`, `invalid_redirect_uri`, `access_denied`, `unsupported_response_type`, `unsupported_response_mode`, `invalid_scope`, `invalid_target`, `login_required`, `consent_required`, `interaction_required`, `request_not_supported`, `request_uri_not_supported`, `registration_not_supported`, `server_error`. `unauthorized_client` en sort. |
| `oidc.authorize_denied.error`         | Liste fermée en sortie : `AUTHORIZE_ERRORS` plus `other`. En entrée, toute chaîne est acceptée et une chaîne hors liste devient `other` ; une valeur qui n'est pas une chaîne lève une erreur. Tests : chacun des quinze codes est conservé, un code inconnu et une chaîne en forme de secret donnent `other`, un nombre est refusé.                                                                  |
| Erreurs d'interaction, `COOKIE_NAMES` | Aucun changement : `INTERACTION_NOT_FOUND` et `INTERACTION_EXPIRED` sont déjà déclarés sur chaque endpoint d'interaction, et la garde E10 lit des cookies déjà nommés.                                                                                                                                                                                                                                |
| `README.md`                           | La phrase « `oidc.authorize_denied.error` is the error AuthBase answers once mapped to the list of section 3.1 » devient : le code de la réponse envoyée, `other` s'il est hors liste. Le tableau E1 cite une chaîne, plus « a string or a list ».                                                                                                                                                    |

### Positives

- La spécification décrit les réponses que les applications clientes reçoivent réellement.
- Une requête hostile ne peut plus faire échouer l'écriture de `oidc.authorize_denied`, et un code
  inattendu du moteur se voit au lieu de se perdre.
- La reprise d'une interaction hérite de la garantie `__Host-` ; l'hypothèse d'infrastructure H9
  n'est plus la seule barrière contre une connexion forcée au compte d'un attaquant.

### Négatives et limites

- L'audience est la même pour toutes les applications : la séparation entre applications repose sur
  le claim `client_id`, que le SDK vérifie, et non sur `aud`. Une API qui vérifie les jetons sans le
  SDK doit le faire elle-même.
- La liste des erreurs dépend de la version du moteur : une montée de version peut en ajouter. La
  valeur `other` et son alerte sont là pour le montrer.
- `FR-ADM-04` change : un client désactivé répond comme un client inconnu à `/oauth/authorize`.
  L'administrateur distingue les deux dans la console et dans l'audit (`admin.client_disabled`).
- La garde E10 est du code AuthBase placé devant le moteur certifié : elle entre dans le périmètre
  du gate sécurité (`apps/idp-api/src/oidc/**`).

### Points laissés ouverts

- **Volume d'audit.** Chaque demande d'autorisation invalide écrit un événement : la limite
  `rl:oauth_authorize:ip` doit s'appliquer avant l'écriture (modèle de menaces, D-09).

Le scope `openid` et `response_mode=fragment` ont été tranchés par Régis KIKI le 25 décembre 2026
(amendement A31, spécification 1.7.0) ; voir la révision ci-dessous.

## Révision du 25 décembre 2026 — `openid` et `response_mode`

Le moteur 9.16.3 laissait passer une demande sans `openid` et acceptait `response_mode=fragment`
pour le flux `code` (constat 12 et points alors ouverts). La section 3.1 exige `openid` et décrit
la réponse de succès en query.

Décision : aligner le moteur sur la spécification.

1. Une demande dont `scope` ne contient pas `openid` est refusée avec `invalid_scope`, sans
   interaction.
2. `response_mode=fragment` est refusé avec `unsupported_response_mode`.
3. Query est le seul mode de succès. La découverte annonce `response_modes_supported: ["query"]`.
4. Un scope inconnu hors de cette décision n'est pas retranché ici : le constat 12 reste vrai
   pour l'ignorance d'un scope inconnu, tant qu'`openid` est présent.

Le moyen exact dans `node-oidc-provider` (configuration, `extraParams`, ou garde Hono avant le
moteur) est à établir à l'implémentation de `apps/idp-api/src/oidc/**`, avec un test pour chaque
refus. Si une garde AuthBase est nécessaire, elle entre dans le gate sécurité.

### A31 — Section 3.1

La ligne `/oauth/authorize` refuse l'absence d'`openid` par `invalid_scope` et
`response_mode=fragment` par `unsupported_response_mode`. La réponse nominale reste
`redirect_uri?code=...&state=...&iss=...`. La découverte ajoute `response_modes_supported: ["query"]`.

### Sécurité et migration

- Aucune donnée n'existe : rien n'est à migrer. `@authbase/contracts` et la spécification changent
  ensemble.
- Le [modèle de menaces](../security/threat-model.md) est révisé : S-12, T-02, T-12, R-05,
  I-04, D-08, E-06, H7 à H9, la ligne 4.17 de la couverture RFC 9700, et les ajouts S-13 et D-09. La
  [checklist](../security/security-review-checklist.md) : A5, O5, O12, O14, O16 à O22, K9, N2, L3.
- Ce qui n'a pas été vérifié : le comportement d'un navigateur réel face à un cookie `__Secure-`
  posé avec `Domain` par un sous-domaine frère (il découle de la définition du préfixe, que seul
  `__Host-` assortit de l'interdiction de `Domain`) ; les codes `interaction_required` et
  `server_error`, établis à la lecture ; la garde E10 et l'audience avec les cookies préfixés, en
  HTTPS, derrière le reverse proxy et avec l'adaptateur d'AuthBase, qui n'existent pas encore.
