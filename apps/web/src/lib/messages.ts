/** Same copy after every `401 INVALID_CREDENTIALS` (`A28`, specification 7.2). */
export const INVALID_CREDENTIALS_MESSAGE =
  'Identifiants invalides. Après plusieurs essais, attendez ou réinitialisez le mot de passe.';

export const INTERRUPTED_LOGIN_TITLE = 'Demande de connexion interrompue';

export const INTERRUPTED_LOGIN_BODY =
  'Cette demande de connexion a expiré ou a été remplacée par une demande plus récente ouverte dans ce navigateur. Revenez à l’application et recommencez la connexion.';

export const REGISTER_ACCEPTED_MESSAGE =
  'Si cette adresse peut être utilisée, un email de vérification a été envoyé.';

export const FORGOT_PASSWORD_ACCEPTED_MESSAGE =
  'Si un compte correspond à cette adresse, un email de réinitialisation a été envoyé.';

export const RESEND_VERIFICATION_ACCEPTED_MESSAGE =
  'Si un compte non vérifié correspond à cette adresse, un email de vérification a été envoyé.';

export const RATE_LIMITED_MESSAGE = 'Trop de tentatives. Réessayez plus tard.';

export const CSRF_INVALID_MESSAGE = 'La session de sécurité a expiré. Rechargez la page.';

export const GENERIC_ERROR_MESSAGE = 'Une erreur est survenue. Réessayez.';
