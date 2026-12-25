const OIDC_ERROR_MESSAGES: Record<string, string> = {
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
};

export function oidcErrorMessage(error: string | undefined): string {
  if (error === undefined || error.length === 0) {
    return 'La demande d’autorisation n’a pas pu aboutir.';
  }
  return OIDC_ERROR_MESSAGES[error] ?? 'La demande d’autorisation n’a pas pu aboutir.';
}

export function oidcErrorCode(error: string | undefined): string | undefined {
  if (error === undefined || !(error in OIDC_ERROR_MESSAGES)) {
    return undefined;
  }
  return error;
}
