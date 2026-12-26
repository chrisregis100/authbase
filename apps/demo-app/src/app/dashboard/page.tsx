import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';

import { getServerSession } from '@authbase/sdk/next';
import { Avatar, Button, Card, Chip, Separator, Typography } from '@heroui/react';

import { ActionLink } from '@/components/action-link';
import { OidcAlert } from '@/components/oidc-alert';
import { loadEnv } from '@/config/env';
import { getAuthRuntime } from '@/lib/auth';

export const dynamic = 'force-dynamic';

export default async function DashboardPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const env = loadEnv();
  const params = await searchParams;
  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    cookies: await cookies(),
  });
  if (session === null) {
    redirect('/api/auth/login?returnTo=/dashboard');
  }

  const { client } = getAuthRuntime();
  let accessExp = session.tokens.expiresAt;
  try {
    const access = await client.verifyAccessToken(session.tokens.accessToken);
    accessExp = access.exp;
  } catch {
    // Access token may already be expired; the refresh button remains available.
  }
  let userInfo: {
    name?: string;
    email?: string;
    emailVerified?: boolean;
  } = {
    name: session.user.name,
    email: session.user.email,
    emailVerified: session.user.emailVerified,
  };
  try {
    userInfo = await client.fetchUserInfo(session.tokens.accessToken);
  } catch {
    // Keep ID-token claims when userinfo is unavailable (expired access token).
  }

  const displayName = userInfo.name ?? session.user.name ?? 'Utilisateur';
  const email = userInfo.email ?? session.user.email ?? '—';
  const emailVerified = userInfo.emailVerified ?? session.user.emailVerified ?? false;
  const initials = initialsFromName(displayName);

  const rows: Array<[string, string]> = [
    ['sub', session.user.sub],
    ['name', userInfo.name ?? session.user.name ?? '—'],
    ['email', email],
    ['emailVerified', String(emailVerified)],
    ['sid', session.user.sid],
    ['amr', (session.user.amr ?? []).join(', ') || '—'],
    ['exp', String(accessExp)],
  ];

  return (
    <div className="grid gap-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex items-center gap-3">
          <Avatar color="accent" variant="soft">
            <Avatar.Fallback>{initials}</Avatar.Fallback>
          </Avatar>
          <div>
            <Typography className="text-2xl font-semibold" type="h1">
              Dashboard
            </Typography>
            <Typography color="muted" type="body-sm">
              Claims vérifiés côté serveur via <code>@authbase/sdk</code>.
            </Typography>
          </div>
        </div>
        <Chip color={emailVerified ? 'success' : 'warning'} size="sm" variant="soft">
          {emailVerified ? 'E-mail vérifié' : 'E-mail non vérifié'}
        </Chip>
      </div>

      {params.error === 'refresh_unavailable' ? (
        <OidcAlert
          message="Le rafraîchissement des jetons est temporairement indisponible. La session locale est conservée."
          title="Rafraîchissement indisponible"
        />
      ) : null}

      <Card>
        <Card.Header>
          <Typography className="text-lg font-semibold" type="h2">
            Claims de session
          </Typography>
          <Card.Description>
            Valeurs lues depuis l’ID token et UserInfo. Les jetons restent dans des cookies
            HttpOnly.
          </Card.Description>
        </Card.Header>
        <Card.Content>
          <dl className="divide-y divide-border">
            {rows.map(([label, value]) => (
              <div
                key={label}
                className="grid grid-cols-1 gap-1 py-3 text-sm sm:grid-cols-[8.5rem_minmax(0,1fr)] sm:gap-3"
              >
                <dt className="font-medium text-muted">{label}</dt>
                <dd className="break-all font-mono text-foreground">{value}</dd>
              </div>
            ))}
          </dl>
        </Card.Content>
        <Separator />
        <Card.Footer className="flex flex-col gap-3 sm:flex-row sm:flex-wrap">
          <form action="/api/auth/refresh" className="w-full sm:w-auto" method="post">
            <Button className="w-full sm:w-auto" type="submit">
              Rafraîchir les jetons
            </Button>
          </form>
          <ActionLink href={`${env.issuer}/account`} variant="outline">
            Portail /account
          </ActionLink>
          <ActionLink href="/api/auth/logout" variant="outline">
            Se déconnecter
          </ActionLink>
        </Card.Footer>
      </Card>
    </div>
  );
}

function initialsFromName(name: string): string {
  const parts = name
    .split(/\s+/)
    .map((part) => part.trim())
    .filter((part) => part !== '');
  if (parts.length === 0) {
    return 'U';
  }
  const first = parts[0]?.[0] ?? 'U';
  const second = parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? '') : (parts[0]?.[1] ?? '');
  return `${first}${second}`.toUpperCase();
}
