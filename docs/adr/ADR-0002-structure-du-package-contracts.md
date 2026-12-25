# ADR-0002 — Structure de `@authbase/contracts`

| Champ    | Valeur                                                           |
| :------- | :--------------------------------------------------------------- |
| Statut   | Proposé                                                          |
| Date     | 25 décembre 2026                                                 |
| Auteur   | Architecte & Sécurité OIDC                                       |
| Concerne | `packages/contracts`, `apps/idp-api`, `apps/web`, `packages/sdk` |

## Contexte

La spécification (section 4.3) place la totalité des schémas de requête et de réponse dans
`@authbase/contracts`, « exposés via `@hono/zod-openapi` », et impose des objets d'entrée
`.strict()`. Le même package est consommé par trois environnements aux contraintes opposées :

- `apps/idp-api` déclare ses routes avec `@hono/zod-openapi` et génère le document OpenAPI ;
- `apps/web` valide ses formulaires dans le navigateur et ne doit embarquer ni Hono ni code Node ;
- `packages/sdk` limite ses dépendances d'exécution à `jose` et `zod` (section 10.3).

Deux règles de validation répondent en outre par un code d'erreur qui leur est propre, distinct de
`400 VALIDATION_ERROR` : la politique de mot de passe (`422 PASSWORD_POLICY_VIOLATION`) et les URIs
de redirection (`400 INVALID_REDIRECT_URI`).

## Options étudiées

### Dépendance à Hono

| Option                                                              | Effet                                                                                                                           |
| :------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------ |
| A. Schémas écrits avec le `z` de `@hono/zod-openapi`                | Hono devient une dépendance d'exécution du navigateur et du SDK.                                                                |
| B. Package `zod` pur ; les routes sont écrites dans `apps/idp-api`  | Le document OpenAPI n'est plus produit par le package de contrats ; chemins, statuts et codes d'erreur sont déclarés deux fois. |
| C. Entrée racine `zod` pur, sous-chemin `./openapi` pour les routes | Une seule déclaration par endpoint ; Hono n'est chargé que par qui importe `./openapi`.                                         |

L'option C est possible parce que Zod 4 porte nativement les métadonnées (`.meta({ id })`) que
`@hono/zod-openapi` lit : aucun schéma n'a besoin d'être construit avec la bibliothèque de Hono.

### Règles à code d'erreur propre

| Option                                                  | Effet                                                                                                                                   |
| :------------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------- |
| A. Tout dans le schéma de requête                       | Un mot de passe trop court répond `400 VALIDATION_ERROR` : contraire à `FR-AUTH-02`.                                                    |
| B. Tout hors du schéma                                  | Une URI `javascript:` franchit la validation de requête ; la règle repose sur la discipline de chaque gestionnaire.                     |
| C. Selon que la règle dépend ou non du contexte serveur | Le mot de passe dépend de l'email et d'une liste serveur : hors schéma. L'URI se juge seule : dans le schéma, avec un marqueur de code. |

## Décision

1. **Deux points d'entrée.** `@authbase/contracts` ne dépend que de `zod`, n'utilise aucun global
   Node et n'a pas d'effet de bord. `@authbase/contracts/openapi` expose `routes` et
   `buildOpenApiDocument()` ; `@hono/zod-openapi` et `hono` y sont des dépendances paires
   facultatives.
2. **Un registre unique.** `endpoints` décrit chaque opération : méthode, chemin, exigences
   d'authentification, schémas, statuts nominaux et codes d'erreur. Les routes OpenAPI en sont
   dérivées mécaniquement, ce qui rend impossible un écart entre le contrat et sa documentation.
3. **Document OpenAPI versionné.** `openapi.json` est généré, commité, et comparé aux schémas par
   les tests : une rupture de contrat apparaît dans le diff de la PR.
4. **Mot de passe.** Les schémas de requête bornent un mot de passe à 1..1024 unités et ne le
   transforment jamais. `checkPasswordPolicy` applique `FR-AUTH-02` et renvoie la liste des critères
   non satisfaits ; le serveur en fait `details.violations`. La liste des mots de passe compromis
   reste côté serveur et s'injecte par une fonction.
5. **URIs de redirection.** `RedirectUriSchema` applique les règles de `SEC-08` indépendantes de
   l'environnement et marque ses erreurs ; `validationErrorCode` en déduit `INVALID_REDIRECT_URI`.
   La règle « `https://` obligatoire en production » dépend de l'environnement : le schéma tolère
   `http://localhost` et `http://127.0.0.1`, et le serveur de production rappelle
   `findRedirectUriViolation`, dont le comportement par défaut les refuse.
6. **Métadonnées d'audit.** Un schéma strict par événement, construit par une fabrique qui lève une
   erreur au chargement si une propriété porte le nom d'un secret, et qui caviarde toute valeur
   ayant la forme d'un secret : `parseAuditMetadata` renvoie l'objet à écrire, où elle est remplacée
   par `[REDACTED]`. Une valeur n'est jamais refusée pour son contenu, sans quoi celui qui la
   choisit (scope demandé, chemin d'une requête refusée) pourrait empêcher l'écriture de
   l'événement. L'interdiction de la section 4.4 ne dépend pas de la vigilance de l'appelant.
7. **Réponses non strictes.** Seules les entrées sont `.strict()` : un serveur peut ajouter une
   propriété de réponse sans casser un client déjà déployé.

## Conséquences

### Positives

- `apps/web` et `packages/sdk` importent les contrats sans Hono ; un test interdit tout import autre
  que `zod` dans l'entrée racine.
- Backend, Frontend, SDK et QA lisent la même déclaration : chemin, entrées, sorties, codes d'erreur.
- Les erreurs de contrat silencieuses sont couvertes par des tests : propriété inconnue acceptée,
  borne de mot de passe décalée, URI dangereuse acceptée, secret dans l'audit.

### Négatives et limites

- `zod` entre dans le bundle du navigateur : environ 100 ko compressés pour l'entrée racine, mesurés
  avec `esbuild`. Un passage à `zod/mini` resterait possible sans changer les types exportés.
- Le typage des routes dérivées repose sur un type calculé et une assertion dans
  `src/openapi/routes.ts`. Un test d'intégration Hono vérifie que les gestionnaires reçoivent bien
  les types attendus.
- La comparaison des URIs en production exige un second appel côté serveur. Oublié, il laisserait
  passer `http://localhost` en production : le point figure dans la
  [checklist de revue](../security/security-review-checklist.md).
- La détection par forme des secrets dans l'audit est une heuristique ; la barrière structurelle
  est la liste fermée de propriétés. Elle ne distingue pas une empreinte de clé d'un jeton opaque de
  256 bits : citée dans le motif d'une révocation, une empreinte est enregistrée `[REDACTED]`, à
  côté du `kid` du même événement.
- Le serveur doit écrire l'objet renvoyé par `parseAuditMetadata`, jamais celui qu'il lui a passé.
  Oublié, ce point annulerait le caviardage : il figure dans la
  [checklist de revue](../security/security-review-checklist.md).

### Sécurité et migration

- Retirer `.strict()` d'une entrée, élargir un schéma de métadonnées d'audit ou assouplir
  `RedirectUriSchema` fait échouer les tests du package : ces changements passent par une PR sur
  `packages/contracts` et par le gate sécurité.
- Toute évolution incompatible d'un schéma d'entrée ou de sortie suit le protocole de la section
  10.2 et incrémente la version de la spécification.
