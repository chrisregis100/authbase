import { REQUIRED_SCOPE, SCOPES, type Scope } from '@authbase/contracts';

const SCOPE_LABELS: Record<Scope, { readonly label: string; readonly description: string }> = {
  openid: {
    label: 'Confirmer votre identité',
    description: 'Permet à l’application de confirmer votre identité AuthBase.',
  },
  profile: {
    label: 'Consulter votre nom et photo de profil',
    description: 'Nom, photo de profil et date de dernière mise à jour.',
  },
  email: {
    label: 'Consulter votre adresse email et son statut de vérification',
    description: 'Adresse email et indicateur de vérification.',
  },
  offline_access: {
    label: 'Maintenir votre connexion en arrière-plan',
    description: 'Autorise l’émission d’un jeton de rafraîchissement.',
  },
};

export function isKnownScope(value: string): value is Scope {
  return (SCOPES as readonly string[]).includes(value);
}

export function scopeLabel(name: string): string {
  return isKnownScope(name) ? SCOPE_LABELS[name].label : name;
}

export function scopeDescription(name: string): string {
  return isKnownScope(name) ? SCOPE_LABELS[name].description : name;
}

/**
 * Consent is all-or-nothing: the IdP refuses a subset of the known requested scopes.
 * Unknown tokens that a relying party may still send are ignored.
 */
export function approvedConsentScopes(requested: readonly { readonly name: string }[]): Scope[] {
  const scopes: Scope[] = [];
  for (const item of requested) {
    if (isKnownScope(item.name) && !scopes.includes(item.name)) {
      scopes.push(item.name);
    }
  }
  if (!scopes.includes(REQUIRED_SCOPE)) {
    scopes.unshift(REQUIRED_SCOPE);
  }
  return scopes;
}
