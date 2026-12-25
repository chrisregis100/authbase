import { API_ERROR_STATUS } from '@authbase/contracts';
import type { ApiError, ApiErrorCode } from '@authbase/contracts';

const DEFAULT_MESSAGES: Record<ApiErrorCode, string> = {
  VALIDATION_ERROR: 'Les données soumises sont invalides.',
  INVALID_REDIRECT_URI: "L'URI de redirection est invalide.",
  TOKEN_INVALID_OR_EXPIRED: 'Le jeton est invalide ou expiré.',
  CURRENT_PASSWORD_INVALID: 'Le mot de passe actuel est invalide.',
  UNAUTHORIZED: 'Authentification requise.',
  INVALID_CREDENTIALS: 'Identifiants invalides.',
  MFA_INVALID_CODE: 'Code MFA invalide.',
  FORBIDDEN: 'Accès refusé.',
  CSRF_INVALID: 'Jeton CSRF invalide.',
  EMAIL_NOT_VERIFIED: "L'adresse email n'est pas vérifiée.",
  CLIENT_DISABLED: 'Le client OAuth est désactivé.',
  INTERACTION_NOT_FOUND: "L'interaction est introuvable.",
  CLIENT_NOT_FOUND: 'Le client OAuth est introuvable.',
  SESSION_NOT_FOUND: 'La session est introuvable.',
  CONSENT_NOT_FOUND: 'Le consentement est introuvable.',
  CLIENT_ID_CONFLICT: 'Ce client_id est déjà utilisé.',
  KEY_ROTATION_CONFLICT: 'La rotation de clé est impossible.',
  INTERACTION_EXPIRED: "L'interaction a expiré.",
  PASSWORD_POLICY_VIOLATION: 'Le mot de passe ne respecte pas la politique.',
  RATE_LIMITED: 'Trop de requêtes.',
  INTERNAL_ERROR: 'Une erreur interne est survenue.',
  SERVICE_UNAVAILABLE: 'Le service est temporairement indisponible.',
};

export function apiErrorBody(
  code: ApiErrorCode,
  requestId: string,
  message: string = DEFAULT_MESSAGES[code],
): ApiError {
  return { code, message, requestId };
}

export function statusForError(code: ApiErrorCode): number {
  return API_ERROR_STATUS[code];
}

export function errorCodeForStatus(status: number): ApiErrorCode {
  if (status === 503) {
    return 'SERVICE_UNAVAILABLE';
  }
  if (status === 401) {
    return 'UNAUTHORIZED';
  }
  if (status === 403) {
    return 'FORBIDDEN';
  }
  if (status === 429) {
    return 'RATE_LIMITED';
  }
  if (status === 400) {
    return 'VALIDATION_ERROR';
  }
  return 'INTERNAL_ERROR';
}
