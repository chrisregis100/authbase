export const OIDC_ERROR_MESSAGES: Record<string, string> = {
  login_required: 'SSO silencieux impossible : aucune session AuthBase active (login_required).',
  consent_required: 'Un consentement explicite est requis pour cette application.',
  access_denied: 'La demande de connexion a été refusée.',
  invalid_grant: 'Le rafraîchissement des jetons a échoué. Reconnectez-vous.',
  callback_failed: 'Le retour AuthBase n’a pas pu être validé.',
  cross_site_refresh: 'Le rafraîchissement des jetons a été refusé.',
};

export function oidcErrorMessage(error: string | undefined): string | undefined {
  if (error === undefined || error === '') {
    return undefined;
  }
  return OIDC_ERROR_MESSAGES[error] ?? `Erreur OIDC : ${error}`;
}
