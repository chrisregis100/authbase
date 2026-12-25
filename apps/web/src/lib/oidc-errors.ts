const OIDC_ERROR_MESSAGES = {
  invalid_request: 'La demande d’autorisation est invalide.',
  invalid_client: 'L’application cliente est inconnue ou désactivée.',
  invalid_scope: 'Les autorisations demandées sont invalides.',
  unsupported_response_mode: 'Le mode de réponse demandé n’est pas pris en charge.',
  unauthorized_client: 'L’application cliente n’est pas autorisée.',
  access_denied: 'L’accès a été refusé.',
  server_error: 'Le serveur d’autorisation a rencontré une erreur.',
  temporarily_unavailable: 'Le service est temporairement indisponible.',
  invalid_redirect_uri: 'L’URI de redirection est invalide.',
  login_required: 'Une connexion est requise.',
  consent_required: 'Un consentement est requis.',
  interaction_required: 'Une interaction est requise.',
} as const;

type OidcErrorCode = keyof typeof OIDC_ERROR_MESSAGES;

const FALLBACK_ERROR_MESSAGE = 'La demande d’autorisation n’a pas pu aboutir.';

export function oidcErrorMessage(error: string | undefined): string {
  const code = oidcErrorCode(error);
  return code === undefined ? FALLBACK_ERROR_MESSAGE : OIDC_ERROR_MESSAGES[code];
}

export function oidcErrorCode(error: string | undefined): OidcErrorCode | undefined {
  if (error === undefined || !isOidcErrorCode(error)) {
    return undefined;
  }
  return error;
}

function isOidcErrorCode(error: string): error is OidcErrorCode {
  return Object.hasOwn(OIDC_ERROR_MESSAGES, error);
}
