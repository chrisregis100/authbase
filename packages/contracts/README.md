# @authbase/contracts

Single source of truth for the internal API of AuthBase SSO (`/healthz`, `/readyz`, `/api/v1/*`):
Zod request and response schemas, inferred TypeScript types, canonical error codes, cursor
pagination, the `audit_logs` event catalogue, scopes and OIDC claims, and the shared validation
rules. It implements version `1.6.0` of the specification, Phase 1 endpoints only.

## Entry points

| Import                             | Content                                                      | Depends on                  |
| :--------------------------------- | :----------------------------------------------------------- | :-------------------------- |
| `@authbase/contracts`              | Everything below except the routes. Safe in a browser.       | `zod`                       |
| `@authbase/contracts/openapi`      | `routes` for `@hono/zod-openapi` and `buildOpenApiDocument`. | `@hono/zod-openapi`, `hono` |
| `@authbase/contracts/openapi.json` | Generated OpenAPI 3.1 document, committed.                   | nothing                     |

`@hono/zod-openapi` and `hono` are optional peer dependencies: `apps/web` and `packages/sdk` install
neither. The root entry imports nothing but `zod`, uses no Node.js global and has no side effect.

## Naming

- Schemas: `<Operation>{Params|Query|Request|Response}Schema`, for example `LoginRequestSchema`,
  `ListClientsQuerySchema`, `RevokeSigningKeyParamsSchema`. `Request` is the JSON body.
- Types: the schema name without `Schema` (`LoginRequest`), inferred from the parsed output. Where
  parsing applies a default or a coercion, `<Name>Input` is the type before parsing
  (`CreateClientRequestInput`, `ListClientsQueryInput`): forms and fetch calls use `Input`.
- Shared objects: `SessionUserSchema`, `OAuthClientSchema`, `SigningKeySchema`,
  `AccountSessionSchema`, `AuthorizedAppSchema`, `AuditLogEntrySchema`, `PageInfoSchema`.
- Operations are keyed in camelCase in `endpoints` and `routes` (`login`, `createClient`,
  `revokeSigningKey`); the key is also the OpenAPI `operationId`.
- Constants are `UPPER_SNAKE_CASE` tuples or objects (`SCOPES`, `API_ERROR_STATUS`,
  `AUDIT_EVENT_TYPES`); there is no `enum`.

Every object parsed from a request is a `z.strictObject`: an unknown property is a
`400 VALIDATION_ERROR`. Response schemas are not strict, so a server can add a property without
breaking deployed clients.

## Endpoints

`endpoints` describes each operation: `method`, `path` (as in the specification, `:name`
parameters), `auth`, `params`, `query`, `body`, `responses` by status, and `errors`, the canonical
codes the operation can answer with.

```ts
import { buildPath, endpoints, LoginResponseSchema } from '@authbase/contracts';
import type { LoginRequest } from '@authbase/contracts';

const body: LoginRequest = { email, password };
const response = await fetch(endpoints.login.path, { method: 'POST', body: JSON.stringify(body) });
const result = LoginResponseSchema.parse(await response.json());

buildPath(endpoints.getClient.path, { id }); // percent-encodes each parameter
```

`auth` follows the legend of the specification: `csrf` (`X-CSRF-Token`, CSRF cookie and `Origin`),
`session`, `admin` (session of an `admin` user), `interaction` (interaction cookie matching `:uid`).

## Server: `@hono/zod-openapi`

```ts
import { OpenAPIHono } from '@hono/zod-openapi';
import {
  API_ERROR_STATUS,
  toValidationErrorDetails,
  validationErrorCode,
} from '@authbase/contracts';
import { routes } from '@authbase/contracts/openapi';

const app = new OpenAPIHono({
  defaultHook: (result, c) => {
    if (result.success) return;
    const code = validationErrorCode(result.error.issues); // VALIDATION_ERROR | INVALID_REDIRECT_URI
    return c.json(
      { code, message, details: toValidationErrorDetails(result.error.issues), requestId },
      API_ERROR_STATUS[code],
    );
  },
});

app.openapi(routes.login, (c) => {
  const { email, password } = c.req.valid('json'); // typed, email already normalized
  return c.json({ status: 'authenticated', user }, 200);
});
```

- `routes.<name>.getRoutingPath()` is the `:name` path of the specification.
- A request whose content type is not JSON never reaches a handler: `@hono/zod-openapi` throws an
  `HTTPException` with status 415 before validation. The specification has no code for it; map it
  in `app.onError` (see the open points below).
- Validation messages written in this package are in French. Call `z.config(z.locales.fr())` once
  at startup so that the built-in Zod messages are too.

## OpenAPI document

```sh
pnpm --filter @authbase/contracts openapi        # build, then write packages/contracts/openapi.json
pnpm --filter @authbase/contracts openapi:check  # fail if the committed document is out of date
```

The command fails if the generator prints anything. `pnpm test` also fails when `openapi.json`
differs from what the schemas generate, so a schema change must come with the regenerated document.

## Transverse contracts

| Subject      | Exports                                                                                                                                                                                                                                                                                             |
| :----------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Errors       | `ApiErrorSchema`, `API_ERROR_STATUS`, `API_ERROR_DETAILS_SCHEMAS`, `validationErrorCode`, `toValidationErrorDetails`                                                                                                                                                                                |
| Pagination   | `PaginationQuerySchema`, `PageInfoSchema`, `paginatedResponseSchema`, `encodeCursor`, `decodeCursor`                                                                                                                                                                                                |
| Audit        | `AUDIT_EVENT_METADATA_SCHEMAS`, `parseAuditMetadata`, `StorableAuditMetadata<Event>`, `AuditEventMetadata<Event>`, `AUDIT_METADATA_FORBIDDEN_KEYS`, `redactSecrets`, `looksLikeSecret`, `AUDIT_REDACTED`, `AUDIT_TRUNCATED`, `AUTHORIZE_ERRORS`, `AUTHORIZE_DENIED_ERRORS`, `AUTHORIZE_ERROR_OTHER` |
| Scopes       | `SCOPES`, `SCOPE_CLAIMS`, `claimsForScopes`, `ScopeSetSchema`, `parseScopeParameter`                                                                                                                                                                                                                |
| Claims       | `IdTokenClaimsSchema`, `AccessTokenClaimsSchema`, `UserInfoClaimsSchema`, `JWT_TYP`                                                                                                                                                                                                                 |
| Email        | `EmailSchema`, `normalizeEmail`, `emailLocalPart`                                                                                                                                                                                                                                                   |
| Password     | `PasswordInputSchema`, `checkPasswordPolicy`, `compromisedPasswordKey`, `passwordLength`, `PASSWORD_MIN_LENGTH`, `PASSWORD_MAX_LENGTH`                                                                                                                                                              |
| Redirect URI | `RedirectUriSchema`, `findRedirectUriViolation`, `isValidRedirectUri`, `isRegisteredRedirectUri`                                                                                                                                                                                                    |
| HTTP names   | `COOKIE_NAMES`, `CSRF_HEADER_NAME`, `REQUEST_ID_HEADER_NAME`                                                                                                                                                                                                                                        |

### Rules a server must apply on top of the schemas

Two rules answer with their own error code, so the request schemas deliberately do not enforce them:

1. **Password policy (`FR-AUTH-02`)**. The server calls
   `checkPasswordPolicy(password, { email, currentPassword, isCompromised })` and answers
   `422 PASSWORD_POLICY_VIOLATION` with `details: { violations }` when the result is not empty.
   `apps/web` may call the same function without `isCompromised` for inline feedback.
   - **One form.** `@authbase/crypto` hashes and verifies the Unicode NFKC form of a password
     (NIST SP 800-63B). Every rule is evaluated on that form, so that none judges another string
     than the one an attacker has to guess: the length, in Unicode code points; the compromised
     list; the local part of the email; the comparison with the current password. The values the
     password is compared with are brought to the same form by the function: pass the email and
     the current password as they were received.
   - **Never normalize outside.** Request bodies carry the password as it was typed: the schemas
     never trim nor normalize it, and the server passes that same string to `checkPasswordPolicy`
     and to `hashPassword` or `verifyPassword`.
   - **Compromised list.** It is not part of this package, which ships to the browser: the server
     supplies the lookup. It receives `compromisedPasswordKey(password)`, the NFKC form
     lowercased, and the server builds its list with the same function.
   - **Case.** The compromised list and the local part are compared with `toLowerCase()`, not
     with a full case folding: `ß` and `ss` stay distinct. The current password is compared with
     its case, since the hash keeps it.
   - **Bounds.** A request body bounds a password to 1..1024 UTF-16 code units as received; the
     policy bounds its NFKC form to 12..128 code points. Normalization changes the length both
     ways (`e` + U+0301 counts once, `…` counts three times, U+FDFA eighteen), and the policy
     always follows the hash. No password the policy accepts is refused by the schema: a
     character of an NFKC string takes 6 code units at most however it is written (Unicode 17),
     hence 768 for 128 characters. The longest string the hash function can receive is a login password of
     1024 code units, 18 432 code points once normalized.
   - **Malformed strings.** `PasswordInputSchema` refuses a string with a lone UTF-16 surrogate,
     in every body that carries a password, login included, with `400 VALIDATION_ERROR`. Such a
     string has no UTF-8 encoding: hashed, two different passwords would verify each other. A
     caller that does not go through a request schema (a command line, a seed) must parse the
     password with `PasswordInputSchema` before it calls the policy or the hash function.
2. **Redirect URIs (`SEC-08`)**. `RedirectUriSchema` enforces every rule that does not depend on the
   environment and tolerates `http://localhost` and `http://127.0.0.1`. In production the server
   must also reject any URI for which `findRedirectUriViolation(uri)` is not `null`; its default
   options refuse every `http://` URI. At `/oauth/authorize` and `/oauth/logout`, compare with
   `isRegisteredRedirectUri`, which never normalizes.

`UpdateClientRequestSchema` can only check the consent rule of third-party clients when both
`isFirstParty` and `requireConsent` are sent: the server checks it again on the merged client.

### Audit metadata

`parseAuditMetadata(eventType, metadata)` must be called before every insert into `audit_logs`,
and the object it **returns** is the one to store, never its argument. The compiler enforces it
when the function that inserts asks for the type of that object, `StorableAuditMetadata<Event>`,
which no other function yields:

```ts
import type { AuditEventType, StorableAuditMetadata } from '@authbase/contracts';

function writeAuditEvent<Event extends AuditEventType>(
  eventType: Event,
  metadata: NoInfer<StorableAuditMetadata<Event>>,
): Promise<void>;

const metadata = parseAuditMetadata('oidc.authorize_denied', { error, scopes });
await writeAuditEvent('oidc.authorize_denied', metadata); // compiles
await writeAuditEvent('oidc.authorize_denied', { error, scopes }); // does not
await writeAuditEvent('oidc.authorize_granted', metadata); // does not: another event
```

`NoInfer` is what refuses the metadata of another event: without it TypeScript widens `Event`.
The type is a mark for the compiler only, nothing is added to the object, and it guards against a
slip, not against a cast. Three barriers keep secrets out of `metadata`:

1. each event has a strict schema, so only the properties of the catalogue are accepted;
2. a schema that declares a property named like a credential (`AUDIT_METADATA_FORBIDDEN_KEYS`)
   throws when the module loads;
3. every string is redacted before it is returned: what has the shape of a credential AuthBase
   issues or stores is replaced by `[REDACTED]` (`AUDIT_REDACTED`).

The third barrier redacts and never refuses. A refusal would let whoever chooses a string keep an
event out of the log: an unsupported scope of 43 letters in `oidc.authorize_denied`, a request
that makes the OIDC engine answer a code the list of that event does not have, a path segment of
43 characters in `admin.access_denied`. `parseAuditMetadata` therefore throws for a defect of the
calling code only (unknown property, wrong type, value outside a list the server fills from its
own data), never for the content of a string.

What is redacted (`redactSecrets`, `looksLikeSecret`):

| Shape                                                                                        | Where                                                                   |
| -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| JWT, `ab_sec_` secret, Argon2 hash, `otpauth://` URI, `Authorization` value, AuthBase cookie | Every string, anywhere in the text                                      |
| Run of 43 token characters or more (opaque token of 256 bits, `code_verifier`), TOTP secret  | Every string except `kid`, anywhere in the text                         |
| TOTP code, recovery code                                                                     | Every string except `kid`, when it is the whole value or a path segment |

A shape is recognized in the writings that keep the secret usable or readable, not only in the one
AuthBase produces:

| Shape                 | Writings recognized                                                                                                                                                                                                                      |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Every shape           | In fullwidth or other compatibility characters, and with invisible characters in it (zero-width space, soft hyphen): the text is also read in its NFKC form without `Default_Ignorable_Code_Point`                                       |
| Run of 43 characters  | Alphabet of a `code_verifier` (RFC 7636): letters, digits, `-`, `.`, `_`, `~`, which covers base64url, base64 without `+` nor `/`, and hexadecimal in any case; after a percent-encoded character                                        |
| JWT                   | Shorter than 43 characters too, glued to a prefix or without signature. Wrapped on several lines, with percent-encoded dots or with spaces around them: each piece of 43 characters or more, which leaves at most the end of a signature |
| `ab_sec_` secret      | Prefix in any case; inside Basic credentials, which are a run of 43 characters or more                                                                                                                                                   |
| `Authorization` value | Schemes `Bearer` and `Basic` in any case, followed by any blank characters; any value after `Authorization:` or when the scheme and the value are the whole string, a value of 20 characters or more elsewhere                           |
| Argon2 hash           | Without its first `$`, with `$` percent-encoded, identifier in any case                                                                                                                                                                  |
| `otpauth://` URI      | Scheme in any case, percent-encoded; the `secret` of a query alone is a TOTP secret                                                                                                                                                      |
| AuthBase cookie       | With or without `__Host-` or `__Secure-`, its `.sig` signature, `name=value`, `name: value`, `"name":"value"`, spaces around the separator, `=` percent-encoded                                                                          |
| TOTP secret           | 32 base32 characters in any case, with or without `=` padding, in one piece or in groups of four or of eight separated by a space or a hyphen, after `_`, `-` or a percent-encoded character                                             |
| TOTP code             | `123456`, `123 456`, `123-456`, between quotes or other punctuation                                                                                                                                                                      |
| Recovery code         | In any case, with a hyphen, a space or nothing in the middle, with the letters Crockford base32 reads as digits (`O`, `I`, `L`), between quotes or other punctuation                                                                     |

A text is redacted as it is written, then read again in its plain writing (NFKC, without invisible
characters); the path of `admin.access_denied` is redacted as received, then read again
percent-decoded. A secret found in either reading is redacted, since the second writing can hide a
secret the first one shows as well as reveal one. The text is recorded as it was written, unless
the second reading reveals a secret: that writing is then the one recorded, redacted. The token
characters glued to a redacted secret are redacted with it: `totp_<secret>` is recorded
`[REDACTED]`.

What this costs: a public value that shares one of these writings is redacted too.

- 32 letters and digits from `2` to `7` in a row, in any case: an identifier of 32 base62
  characters about once in eight, 32 hexadecimal characters once in ten thousand (a UUID with its
  hyphens and a SHA-1 never are).
- Eight words of four letters in a row, or four of eight, separated by single spaces or hyphens.
- A run of 43 characters or more that contains dots: a long host name, a package name with its
  version.
- As a whole value or a path segment: six digits (`/admin/204512`), `123 456`, some pairs of
  five-letter words joined by a hyphen (`state-reset`, not `token-reset`), and ten letters and
  digits with a digit at least (`1798192800`, `sha256hash`).

What is not recognized, because nothing tells it from an ordinary text:

- a TOTP code or a recovery code inside a longer text (`code 204715 refused`), and a recovery code
  of ten letters without any digit written in one piece;
- a TOTP secret glued to other letters or digits, which makes a word of 33 to 42 characters;
- a secret cut in pieces by blank characters other than the groups above, or re-encoded: a TOTP
  secret in hexadecimal has the 40 characters of a SHA-1, a token in standard base64 is cut by
  its `+` and `/` as a path is by its slashes, a text percent-encoded twice has no shape;
- an AuthBase cookie whose name changed case: the name is matched as a browser sends it, since a
  case-insensitive match would redact environment variables such as `AUTHBASE_ISSUER=...`. A
  session token is still redacted by its length.

A JWK thumbprint has the length and the alphabet of an opaque token, and nothing tells them
apart. It is recorded where the schema says the value is a public identifier (`kid`), and redacted
in a free text: a revocation `reason` that quotes a thumbprint is accepted by
`RevokeSigningKeyRequestSchema` and recorded with `[REDACTED]` in its place, next to the `kid` of
the same event. `client_id` is a column of `audit_logs`, not a `metadata` property: the server
writes there the public `client_id` of a client that is registered when the event occurs, and
`NULL` when the `client_id` it received designates none (specification, section 5.2).

Properties whose value is chosen outside AuthBase accept any string and bound what they record:

| Property                                     | Chosen by                                  | Recorded                                                                                                                                                                  |
| -------------------------------------------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scopes`, `addedScopes` (OIDC and consent)   | Caller of `/oauth/*`                       | A scope of `SCOPES` as it is; another one if it is a `scope-token` of 128 characters at most that does not look like a secret, `[REDACTED]` otherwise; 64 entries at most |
| `prompt` (`oidc.authorize_granted`)          | Caller                                     | `none`, `login`, `consent`, `select_account`; `[REDACTED]` for any other value                                                                                            |
| `error` (`oidc.authorize_denied`)            | OIDC engine, for the request of the caller | One of the fifteen codes of `AUTHORIZE_ERRORS` as it is; `other` (`AUTHORIZE_ERROR_OTHER`) for any other string, compared exactly                                         |
| `tokenTypeHint` (`oidc.token_revoked`)       | Caller                                     | `refresh_token` or `access_token`; omitted otherwise, as RFC 7009 lets a server ignore a hint                                                                             |
| `path` (`admin.access_denied`)               | Caller                                     | Without query string nor fragment, redacted segment by segment, 512 characters at most                                                                                    |
| `reason` (`admin.jwks_key_*`)                | Administrator                              | Redacted, 500 characters at most                                                                                                                                          |
| `errorCode`, `statusCode` (back-channel, P2) | Relying party                              | Redacted, 64 characters at most; any status from 0 to 999                                                                                                                 |

A value that was cut ends with `[TRUNCATED]` (`AUDIT_TRUNCATED`). U+0000 and lone surrogates, which
PostgreSQL `jsonb` refuses, are replaced by U+FFFD. Every other property is a closed value:
boolean, count, UUIDv7, member of a list, `kid`.

What the server must do:

- store the returned object, in the same transaction as the mutation it describes;
- fill a closed property from a closed value: `kid` comes from the `signing_keys` row, never from
  the request path; `errorCode` is the code of the transport error, never a piece of the response
  of the relying party;
- pass to `oidc.authorize_denied.error` the `error` code of the authorization response that was
  sent, as the OIDC engine answered it and without mapping it: one event per request, with the
  last code when the engine reports two errors for it. A code that is not in `AUTHORIZE_ERRORS`
  comes back as `other` and is never refused. The server then writes the original code in the
  application log at level `warn`, with the `requestId`, if it matches `^[a-z_]{1,64}$`; `other`
  in production is an alert, and the list is completed by a revision of the specification
  (ADR-0004, E9);
- treat a `ZodError` as a defect: answer `500 INTERNAL_ERROR`, roll the mutation back and log the
  event type and the paths of the issues, without their values. Never catch it to go on without
  the event;
- pass no request body, header or token to `metadata`, even though they would come back redacted:
  the redaction is a safety net, recognized by shape, and a secret AuthBase does not issue (the
  password of a user) has no shape.

## Decisions of specification 1.1.0 on the OIDC engine

Version `1.1.0` settles the five gaps between the specification and `node-oidc-provider` that
ADR-0001 listed as E1 to E5 (specification, section 10.5). In these contracts:

| Gap | Decision                                                                                           | In the contracts                                                                                                                                                         |
| --- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| E1  | `/oauth/userinfo` is a Hono route of AuthBase that verifies the JWT itself (section 3.1)           | The route validates the claims with `AccessTokenClaimsSchema`, whose `aud` is a single string (ADR-0004, E6), and answers with `UserInfoClaimsSchema`                    |
| E2  | The `jti` of the `access_token` is the opaque identifier of the engine, not a UUIDv7 (section 3.2) | `AccessTokenClaimsSchema.jti` is a non-empty string                                                                                                                      |
| E3  | Resume cookie `__Secure-authbase_resume`, `Path=/oauth/authorize/<uid>` (section 3.4, `SEC-06`)    | `COOKIE_NAMES.secure.resume` and `COOKIE_NAMES.insecure.resume`; no `/api/v1` endpoint reads it, so the OpenAPI document does not declare it                             |
| E4  | One interaction at a time per browser; the replaced one gets `404 INTERACTION_NOT_FOUND` (3.4)     | Already declared on every interaction endpoint; the web application shows the screen of an interrupted request, the same as for `410 INTERACTION_EXPIRED` (ADR-0004, E7) |
| E5  | Refresh token expiry is `min(first issuance + 30 days, now + 14 days)` at each rotation (3.2)      | Nothing: no contract carries a refresh token lifetime                                                                                                                    |

`/oauth/userinfo` is not an `/api/v1` endpoint: it answers with OAuth bearer errors
(`WWW-Authenticate`), not with `ApiError`, and stays out of `endpoints` and of `openapi.json`.

## Decisions of specification 1.2.0

Version `1.2.0` applies the amendments A1 to A22 of the security review of Phase 0 (ADR-0003, A1
to A12; ADR-0004, A13 to A22 and decisions E6 to E10; specification, section 10.5). In these
contracts:

| Amendment          | Decision                                                                                                                                                                          | In the contracts                                                                                                                                                                            |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A1                 | The password is normalized to NFKC before every control and before the hash; a lone surrogate is a `400 VALIDATION_ERROR` (`FR-AUTH-02`)                                          | `checkPasswordPolicy`, `passwordLength` and `compromisedPasswordKey` judge the NFKC form; `PasswordInputSchema` refuses a malformed string                                                  |
| A3                 | `timestamptz(3)`: the millisecond is the precision of the timestamps and of the sort key of cursors (5.1)                                                                         | Nothing: `TimestampSchema` accepts the output of `Date.prototype.toISOString()`, and a cursor `sortKey` built from it loses nothing                                                         |
| A5                 | `CHECK` constraints on the arrays of `oauth_clients` (5.2)                                                                                                                        | Nothing: the request schemas already refuse an empty `redirectUris`, `allowedScopes` without `openid`, a grant type other than `authorization_code` and `refresh_token`, and a `null` entry |
| A6                 | Nine values of `refresh_tokens.revoked_reason` (5.2)                                                                                                                              | Nothing: no contract carries the revocation reason of a refresh token                                                                                                                       |
| A8                 | `audit_logs.client_id` is the public `client_id`, without foreign key (5.2)                                                                                                       | Nothing: `AuditLogEntrySchema.clientId`, nullable, and the `clientId` filter already were the public `client_id`                                                                            |
| A13, A21 (E7)      | One screen for `410 INTERACTION_EXPIRED` and `404 INTERACTION_NOT_FOUND` (`FR-OIDC-02`, 7.2)                                                                                      | Nothing: both codes are declared on every interaction endpoint                                                                                                                              |
| A14, A15 (E8)      | `/oauth/authorize` answers the codes of the OIDC engine, not rewritten; a `disabled` client answers `invalid_client` on the `/error` page, like an unknown one (`FR-ADM-04`, 3.1) | `AUTHORIZE_ERRORS` holds the fifteen codes; `unauthorized_client` left it                                                                                                                   |
| A16, A17, A22 (E6) | The `aud` of the `access_token` is one string equal to `userinfo_endpoint`; a verifier also checks `client_id` (3.1, 3.2, 8.1)                                                    | `AccessTokenClaimsSchema.aud` is a non-empty string, no longer a string or a list; `client_id` is required                                                                                  |
| A18, A20 (E10)     | Before the engine resumes `/oauth/authorize/<uid>`, the interaction cookie and every occurrence of the resume cookie must equal `<uid>` (3.4, `SEC-06`)                           | Nothing: the guard reads `COOKIE_NAMES.*.interaction` and `COOKIE_NAMES.*.resume`                                                                                                           |
| A19 (E9)           | `oidc.authorize_denied.error` is the code of the response sent, or `other` (4.4)                                                                                                  | Closed list `AUTHORIZE_DENIED_ERRORS`; any string is accepted and one outside `AUTHORIZE_ERRORS` is recorded `other` (`AUTHORIZE_ERROR_OTHER`)                                              |

A2, A4, A7 and A9 to A12 concern `@authbase/crypto`, `packages/db` and the server: no contract
carries an RSA parameter, a hash, an encrypted envelope or an error of the database driver.

## Decisions of specification 1.3.0

Version `1.3.0` applies amendments A23 to A25 (ADR-0003; specification, section 10.5). A23 and A24
are constraints of `packages/db`. A25 is the Argon2id verification sequence of the server
(`SEC-03`). No contract carries a public JWK, a `CHECK` expression or a memory cost.

## Decisions of specification 1.4.0

Version `1.4.0` applies amendment A26. On both login routes (`POST /api/v1/auth/login` and
`POST /api/v1/interactions/:uid/login`), a locked account answers `401 INVALID_CREDENTIALS`, the
same status, headers and body as an unknown email, `requestId` aside (`FR-AUTH-04`, `FR-AUTH-05`,
`SEC-13`). In these contracts:

| Change                        | In the contracts                                                                                                                                                         |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| No `423`, no `ACCOUNT_LOCKED` | `ACCOUNT_LOCKED` left `API_ERROR_STATUS`; both login endpoints dropped it; `AccountLockedDetails` and `retryAfterSec` are gone                                           |
| Audit of a locked attempt     | `auth.login_failed.reason` accepts `account_locked`, next to `invalid_credentials` and `inactive_status` (section 4.4). The API response still does not name the lockout |

`/api/v1/auth/mfa/verify` is a Phase 2 route and is not in this package.

## Decisions of specification 1.5.0

Version `1.5.0` applies amendment A27. The success write of a login requires `password_hash` to
equal the hash that attempt verified; otherwise the response is `401 INVALID_CREDENTIALS`, with
no session and no MFA challenge (`FR-AUTH-04`, `FR-AUTH-05`, section 3.4). `FR-AUTH-07` and
`FR-AUTH-08` update `password_hash` before revoking sessions, in the same transaction. No schema
changes: both login routes already answer `INVALID_CREDENTIALS`, and the password-reset and
password-change bodies are unchanged.

## Decisions of specification 1.6.0

Version `1.6.0` applies amendment A28. In Phase 1 a lockout sends an alert email, outside the
request (`FR-AUTH-05`). After every `401 INVALID_CREDENTIALS`, `/login` shows the same generic
message (`SEC-13`, section 7.2). The API response of A26 does not change: no schema, error code
or OpenAPI status is added.

## Decisions on points the specification leaves open

Names, codes and statuses come from the specification unchanged. Where it is silent or inconsistent,
the choice below applies until the specification is amended.

| #   | Point                                                                                              | Choice                                                                                                                                             |
| :-- | :------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `client_id` is `ab_cli_<24>` (`FR-ADM-02`) but the seed uses `demo-app-1`                          | `ClientIdSchema` only constrains the alphabet and length; `GENERATED_CLIENT_ID_PATTERN` describes generated ids                                    |
| 2   | `clientId` of audit entries and filters                                                            | Public `client_id` everywhere in the API. Settled by specification 1.2.0: the `audit_logs.client_id` column stores it (section 5.2)                |
| 3   | `GET /interactions/:uid`: section 4.1 omits `params`, section 3.4 has it                           | `params` included; `params.prompt` and `params.loginHint` optional                                                                                 |
| 4   | `POST /auth/logout` is `Session + CSRF` in 4.1 but idempotent `204` in `FR-AUTH-09`                | CSRF only, no `UNAUTHORIZED`                                                                                                                       |
| 5   | Body of `/readyz` when it answers `503`                                                            | `{ status: "not_ready", checks }`, each check `ok` or `error`                                                                                      |
| 6   | Shape of `user` in the login response, of `client`, and of an audit log item                       | `user` as in `/auth/session`; `client` and audit items from the table columns, camelCase, without any secret                                       |
| 7   | Format of timestamps in responses                                                                  | ISO-8601 UTC strings                                                                                                                               |
| 8   | `details` of errors                                                                                | Optional, except: `fieldErrors` (+ `formErrors`) for validation errors, `violations` for the password policy                                       |
| 9   | `FR-AUTH-02` forbids the local part of the email, whatever its length                              | The rule ignores local parts shorter than 3 characters. The length, in code points of the NFKC form, is settled by specification 1.2.0             |
| 10  | `FR-AUTH-08` requires a new password "distinct from the old one" without an error code             | Violation `same_as_current` of `422 PASSWORD_POLICY_VIOLATION`                                                                                     |
| 11  | Maximum length of an email                                                                         | 254 characters                                                                                                                                     |
| 12  | Cursor "signed/structured"                                                                         | Unsigned base64url JSON `{ id, sortKey }`, validated by Zod: it carries no authority                                                               |
| 13  | `requirePkce` is validated by `FR-ADM-02` but absent from the payload of 4.1                       | Not an input; always `true` in responses                                                                                                           |
| 14  | "Editable fields" of `PATCH /admin/clients/:id`                                                    | Every creation field except `clientType`; `clientId` is immutable too                                                                              |
| 15  | `KEY_ROTATION_CONFLICT` mentions an emergency flag the payload lacks; no code for an unknown `kid` | No flag; an unknown `kid` answers `KEY_ROTATION_CONFLICT`                                                                                          |
| 16  | `CLIENT_DISABLED` is tied to no `/api/v1` endpoint                                                 | Declared on the interaction endpoints except `abort`, for a client disabled during an interaction; `/oauth/authorize` answers `invalid_client`     |
| 17  | `FR-AUTH-07` lists `429` for `reset-password`; section 6.3 has no bucket for it                    | `RATE_LIMITED` declared; the threshold is to be specified                                                                                          |
| 18  | Untyped audit fields (`reason`, `changedFields`, `scope`)                                          | Closed lists, see `src/audit.ts`; the `reason` of a JWKS event is a free text                                                                      |
| 19  | Description text of a requested scope                                                              | `requestedScopes[].description` is a free string the server fills                                                                                  |
| 20  | `amr` and `acr` in the `id_token`: always (3.3) or conditional (3.2)                               | Optional                                                                                                                                           |
| 21  | `requestId`                                                                                        | Non-empty string; a UUIDv7 when AuthBase generates it                                                                                              |
| 22  | Bounds the specification does not give                                                             | Description 500, search 100, revocation reason 500, URI 2048; `grantTypes` always contains `authorization_code`; URIs with credentials are refused |
| 23  | `gracePeriodHours`                                                                                 | `0` only in Phase 1 (`ROTATE_SECRET_MAX_GRACE_PERIOD_HOURS`)                                                                                       |
| 24  | Request with a content type other than JSON                                                        | No canonical code exists; `400 VALIDATION_ERROR` is recommended                                                                                    |

## Tests

`pnpm --filter @authbase/contracts test` covers, among others: the rejection of unknown properties
on every request schema at every depth, the bounds of the password policy and the fact that it
judges the NFKC form that is hashed, the refusal of a malformed password, the redirect URI
rejection cases and exact matching, the redaction of secrets in audit metadata in each writing that
keeps them usable, the fact that no caller-chosen value can fail an audit event, the fifteen error
codes of `/oauth/authorize` and the `other` fallback of their audit event, the type that tells the
metadata to store from the one that was validated, the error table, the fact that both login
routes answer a locked account with `401 INVALID_CREDENTIALS` and never `423 ACCOUNT_LOCKED`, the
endpoint inventory against section 4.1, the OpenAPI document, and the absence of any Node.js
dependency in the root entry.
