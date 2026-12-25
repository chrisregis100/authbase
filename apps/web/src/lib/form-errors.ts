import type { ApiError } from '@authbase/contracts';
import { checkPasswordPolicy, type PasswordPolicyViolation } from '@authbase/contracts';

import {
  CSRF_INVALID_MESSAGE,
  GENERIC_ERROR_MESSAGE,
  INVALID_CREDENTIALS_MESSAGE,
  RATE_LIMITED_MESSAGE,
} from './messages';

const POLICY_MESSAGES: Record<PasswordPolicyViolation, string> = {
  too_short: 'Le mot de passe doit contenir au moins 12 caractères.',
  too_long: 'Le mot de passe est trop long.',
  contains_email_local_part: 'Le mot de passe ne doit pas contenir l’identifiant de l’email.',
  same_as_current: 'Le nouveau mot de passe doit être différent de l’actuel.',
  compromised: 'Ce mot de passe est trop courant. Choisissez-en un autre.',
};

export function passwordPolicyMessage(password: string, email?: string): string | undefined {
  const violations = checkPasswordPolicy(password, email === undefined ? {} : { email });
  const first = violations[0];
  return first === undefined ? undefined : POLICY_MESSAGES[first];
}

export function apiErrorMessage(error: ApiError | undefined, status: number): string {
  if (error?.code === 'INVALID_CREDENTIALS') {
    return INVALID_CREDENTIALS_MESSAGE;
  }
  if (error?.code === 'CSRF_INVALID') {
    return CSRF_INVALID_MESSAGE;
  }
  if (error?.code === 'EMAIL_NOT_VERIFIED') {
    return 'Vérifiez votre adresse email avant de continuer.';
  }
  if (error?.code === 'UNAUTHORIZED' || status === 401) {
    return 'Votre session a expiré. Reconnectez-vous.';
  }
  if (error?.code === 'FORBIDDEN') {
    return 'Vous n’avez pas l’autorisation d’effectuer cette action.';
  }
  if (error?.code === 'RATE_LIMITED' || status === 429) {
    return RATE_LIMITED_MESSAGE;
  }
  if (error?.code === 'PASSWORD_POLICY_VIOLATION') {
    return 'Le mot de passe ne respecte pas la politique.';
  }
  if (error?.code === 'CURRENT_PASSWORD_INVALID') {
    return 'Le mot de passe actuel est incorrect.';
  }
  if (error?.code === 'TOKEN_INVALID_OR_EXPIRED') {
    return 'Le lien est invalide ou expiré.';
  }
  if (error?.code === 'INVALID_REDIRECT_URI') {
    return 'Une URI de redirection n’est pas autorisée.';
  }
  if (error?.code === 'VALIDATION_ERROR') {
    return 'Les données soumises sont invalides.';
  }
  if (error?.code === 'CLIENT_NOT_FOUND' || error?.code === 'SESSION_NOT_FOUND') {
    return 'Cet élément est introuvable.';
  }
  if (error?.code === 'CONSENT_NOT_FOUND') {
    return 'Cette application n’est plus autorisée.';
  }
  if (status === 403) {
    return 'Vous n’avez pas l’autorisation d’effectuer cette action.';
  }
  if (status >= 500) {
    return GENERIC_ERROR_MESSAGE;
  }
  return error?.message ?? GENERIC_ERROR_MESSAGE;
}

export function requestIdOf(error: ApiError | undefined, status: number): string | undefined {
  if (status >= 500) {
    return error?.requestId;
  }
  return undefined;
}
