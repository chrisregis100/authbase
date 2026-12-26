import type { DemoEnv, ThemeColor } from '@/config/env';

export type InstanceKind = 'third-party' | 'first-party';

export interface InstancePresentation {
  readonly kind: InstanceKind;
  readonly roleLabel: string;
  readonly roleDescription: string;
  readonly consentHint: string;
}

const PRESENTATION: Record<ThemeColor, InstancePresentation> = {
  blue: {
    kind: 'third-party',
    roleLabel: 'Tiers',
    roleDescription: 'Application tierce — consentement explicite requis.',
    consentHint: 'La première connexion ouvre l’écran de consentement AuthBase.',
  },
  emerald: {
    kind: 'first-party',
    roleLabel: 'First-party',
    roleDescription: 'Application first-party — SSO silencieux après une session AuthBase.',
    consentHint:
      'Une session AuthBase existante peut ouvrir le dashboard sans nouvel écran de login.',
  },
};

export function instancePresentation(themeColor: ThemeColor): InstancePresentation {
  return PRESENTATION[themeColor];
}

export function instanceFromEnv(env: Pick<DemoEnv, 'themeColor'>): InstancePresentation {
  return instancePresentation(env.themeColor);
}
