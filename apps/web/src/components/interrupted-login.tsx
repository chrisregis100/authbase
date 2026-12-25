import { AuthShell } from '@/components/auth-shell';
import { INTERRUPTED_LOGIN_BODY, INTERRUPTED_LOGIN_TITLE } from '@/lib/messages';

export function InterruptedLogin() {
  return (
    <AuthShell title={INTERRUPTED_LOGIN_TITLE}>
      <p className="text-sm leading-relaxed text-foreground">{INTERRUPTED_LOGIN_BODY}</p>
    </AuthShell>
  );
}
