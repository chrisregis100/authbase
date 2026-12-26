import { cookies } from 'next/headers';

import { getServerSession } from '@authbase/sdk/next';
import { Card, Chip, Typography } from '@heroui/react';

import { ActionLink } from '@/components/action-link';
import { OidcAlert } from '@/components/oidc-alert';
import { loadEnv } from '@/config/env';
import { instanceFromEnv } from '@/lib/instance';
import { oidcErrorMessage } from '@/lib/oidc-errors';

export const dynamic = 'force-dynamic';

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const env = loadEnv();
  const instance = instanceFromEnv(env);
  const params = await searchParams;
  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    cookies: await cookies(),
  });
  const errorMessage = oidcErrorMessage(params.error);

  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1.4fr)_minmax(16rem,0.8fr)]">
      <Card className="w-full">
        <Card.Header className="gap-3">
          <Chip size="sm" variant="soft">
            Authorization Code + PKCE
          </Chip>
          <Typography type="h1">{env.appName}</Typography>
          <Card.Description>
            Client OIDC <code>{env.clientId}</code> — jetons uniquement en cookie HttpOnly, jamais
            en localStorage.
          </Card.Description>
        </Card.Header>
        <Card.Content className="gap-4">
          {errorMessage !== undefined ? (
            <OidcAlert message={errorMessage} status="danger" title="Connexion interrompue" />
          ) : null}
          <Typography color="muted" type="body-sm">
            {instance.consentHint}
          </Typography>
        </Card.Content>
        <Card.Footer className="flex flex-col gap-3 sm:flex-row sm:flex-wrap">
          {session === null ? (
            <>
              <ActionLink href="/api/auth/login?returnTo=/dashboard">
                Se connecter avec AuthBase
              </ActionLink>
              <ActionLink href="/api/auth/login?prompt=none&returnTo=/dashboard" variant="outline">
                Tester le SSO silencieux (prompt=none)
              </ActionLink>
            </>
          ) : (
            <>
              <ActionLink href="/dashboard">Ouvrir le dashboard</ActionLink>
              <ActionLink href="/api/auth/logout" variant="outline">
                Se déconnecter
              </ActionLink>
            </>
          )}
        </Card.Footer>
      </Card>

      <Card className="h-fit">
        <Card.Header>
          <Typography className="text-lg font-semibold" type="h2">
            Session RP
          </Typography>
          <Card.Description>État local de cette instance, hors IdP.</Card.Description>
        </Card.Header>
        <Card.Content className="gap-3">
          <dl className="grid gap-3 text-sm">
            <div className="flex items-center justify-between gap-3">
              <dt className="text-muted">Statut</dt>
              <dd>{session === null ? 'Non connecté' : 'Connecté'}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-muted">Cookie</dt>
              <dd className="font-mono text-xs">{env.cookiePrefix}*</dd>
            </div>
            <div className="grid gap-1">
              <dt className="text-muted">Issuer</dt>
              <dd className="break-all font-mono text-xs">{env.issuer}</dd>
            </div>
          </dl>
        </Card.Content>
      </Card>
    </div>
  );
}
