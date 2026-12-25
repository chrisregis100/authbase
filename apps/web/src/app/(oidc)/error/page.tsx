import { AuthShell } from '@/components/auth-shell';
import { oidcErrorCode, oidcErrorMessage } from '@/lib/oidc-errors';

interface ErrorPageProps {
  searchParams: Promise<{ error?: string | string[] }>;
}

export default async function ErrorPage({ searchParams }: ErrorPageProps) {
  const params = await searchParams;
  const raw = Array.isArray(params.error) ? params.error[0] : params.error;
  const code = oidcErrorCode(raw);

  return (
    <AuthShell title="Erreur d’autorisation">
      <p className="text-sm leading-relaxed">{oidcErrorMessage(raw)}</p>
      {code ? <p className="mt-3 font-mono text-xs text-muted-foreground">{code}</p> : null}
    </AuthShell>
  );
}
