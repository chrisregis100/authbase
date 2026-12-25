import { compromisedPasswordKey } from '@authbase/contracts';

import { COMPROMISED_PASSWORD_KEYS } from '../data/compromised-passwords.js';

export function isCompromisedPassword(key: string): boolean {
  return COMPROMISED_PASSWORD_KEYS.has(key);
}

export function isCompromisedPasswordInput(password: string): boolean {
  return isCompromisedPassword(compromisedPasswordKey(password));
}
