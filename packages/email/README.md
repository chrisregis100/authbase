# @authbase/email

Transactional email for AuthBase SSO: transport selection (`resend` | `smtp` | `console`), HTML and
plain-text templates, and a mailer that never writes secrets or tokens to logs (`SEC-14`).

## Transports

| `EMAIL_PROVIDER` | Use                                   | Required extra variables |
| :--------------- | :------------------------------------ | :----------------------- |
| `smtp`           | Local Mailpit (`localhost:1025`)      | `SMTP_HOST`, `SMTP_PORT` |
| `resend`         | Production                            | `RESEND_API_KEY`         |
| `console`        | Local fallback without a mail catcher | none                     |

`EMAIL_FROM` is required for every provider. Defaults match specification section 9.1.

## Templates

- Email verification (`FR-AUTH-01`, `FR-AUTH-03`) — link TTL 24 h
- Existing-account notice (`FR-AUTH-01` anti-enumeration) — no token
- Password reset (`FR-AUTH-06`) — link TTL 30 min
- Password reset confirmation (`FR-AUTH-07`)
- Password changed alert (`FR-AUTH-08`)
- Account lockout alert (`FR-AUTH-05`, A28) — out-of-band; no token, no lock duration, no attempt count

The caller decides whether an address has an account. This package never looks up users: no email is
sent for an unknown address unless the caller asks.

## Logging

Success and failure logs carry `template`, `provider` and `messageId` only. Recipient addresses,
HTML, text bodies, action URLs, tokens and API keys are omitted. Console transport prints the
plain-text body on stdout so a developer can open a local link; that channel is not the application
logger.

## Lockout alert

`mailer.sendAccountLockedAlertOutOfBand(...)` starts delivery and returns immediately. The HTTP
response of login must not wait for the provider (`FR-AUTH-05`).
