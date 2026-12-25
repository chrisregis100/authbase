import { InteractionUidSchema } from '@authbase/contracts';

export type LoginScreen = 'loading' | 'form' | 'interrupted' | 'unverified';

export function initialLoginScreen(interactionUid: string | undefined): LoginScreen {
  if (interactionUid === undefined) {
    return 'form';
  }
  return InteractionUidSchema.safeParse(interactionUid).success ? 'loading' : 'interrupted';
}
