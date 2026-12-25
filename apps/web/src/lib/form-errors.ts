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
  if (error?.code === 'INVALID_CREDENTIALS' || status === 401) {
    return INVALID_CREDENTIALS_MESSAGE;
  }
  if (error?.code === 'RATE_LIMITED' || status === 429) {
    return RATE_LIMITED_MESSAGE;
  }
  if (error?.code === 'CSRF_INVALID') {
    return CSRF_INVALID_MESSAGE;
  }
  if (error?.code === 'PASSWORD_POLICY_VIOLATION') {
    return 'Le mot de passe ne respecte pas la politique.';
  }
  if (error?.code === 'TOKEN_INVALID_OR_EXPIRED') {
    return 'Le lien est invalide ou expiré.';
  }
  if (error?.code === 'VALIDATION_ERROR') {
    return 'Les données soumises sont invalides.';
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
