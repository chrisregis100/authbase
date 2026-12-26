'use client';

import { ListAuthorizedAppsResponseSchema, type AuthorizedApp } from '@authbase/contracts';
import { Avatar, Button, Card, Chip } from '@heroui/react';
import { useEffect, useState } from 'react';

import { ConfirmDialog } from '@/components/confirm-dialog';
import { EmptyPanel } from '@/components/empty-panel';
import { LoadingState } from '@/components/loading-state';
import { ErrorBanner } from '@/components/status-alert';
import { apiDelete, apiGet } from '@/lib/api-client';
import { clientInitials } from '@/lib/client-initials';
import { scopeLabel } from '@/lib/consent-scopes';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';

export function AppsPanel() {
  const [apps, setApps] = useState<AuthorizedApp[]>([]);
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [isLoading, setIsLoading] = useState(true);
  const [pending, setPending] = useState<AuthorizedApp | undefined>();
  const [isRevoking, setIsRevoking] = useState(false);

  const load = async () => {
    const result = await apiGet('/api/v1/account/apps', (value) =>
      ListAuthorizedAppsResponseSchema.parse(value),
    );
    if (!result.ok) {
      if (result.status === 401) {
        window.location.assign('/login?returnTo=/account/apps');
        return;
      }
      setFormError(apiErrorMessage(result.error, result.status));
      setRequestId(requestIdOf(result.error, result.status));
      return;
    }
    setApps(result.data.items);
  };

  useEffect(() => {
    let cancelled = false;
    async function start(): Promise<void> {
      await load();
      if (!cancelled) {
        setIsLoading(false);
      }
    }
    void start();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleRevoke = async () => {
    if (pending === undefined) {
      return;
    }
    setIsRevoking(true);
    setFormError(undefined);
    try {
      const result = await apiDelete(`/api/v1/account/apps/${pending.clientId}`, () => undefined);
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setPending(undefined);
      await load();
    } finally {
      setIsRevoking(false);
    }
  };

  if (isLoading) {
    return <LoadingState label="Chargement des applications" />;
  }

  return (
    <div className="flex flex-col gap-4">
      <h2 className="text-lg font-semibold">Applications autorisées</h2>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {apps.length === 0 ? (
        <EmptyPanel
          title="Aucune application autorisée"
          description="Les applications que vous autorisez apparaîtront ici."
        />
      ) : (
        <ul className="flex flex-col gap-3">
          {apps.map((app) => (
            <li key={app.clientId}>
              <Card>
                <Card.Content className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex min-w-0 items-start gap-3">
                    <Avatar>
                      {app.logoUrl ? <Avatar.Image src={app.logoUrl} alt="" /> : null}
                      <Avatar.Fallback>{clientInitials(app.name)}</Avatar.Fallback>
                    </Avatar>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="font-medium">{app.name}</p>
                        {app.isFirstParty ? (
                          <Chip size="sm" variant="soft" color="accent">
                            Officielle
                          </Chip>
                        ) : null}
                      </div>
                      <p className="text-sm text-muted">Autorisée le {formatDate(app.grantedAt)}</p>
                      <div className="mt-2 flex flex-wrap gap-1">
                        {app.scopes.map((scope) => (
                          <Chip key={scope} size="sm" variant="secondary">
                            {scopeLabel(scope)}
                          </Chip>
                        ))}
                      </div>
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    onPress={() => {
                      setPending(app);
                    }}
                  >
                    Révoquer l’accès
                  </Button>
                </Card.Content>
              </Card>
            </li>
          ))}
        </ul>
      )}
      <ConfirmDialog
        open={pending !== undefined}
        onOpenChange={(open) => {
          if (!open) {
            setPending(undefined);
          }
        }}
        title="Révoquer l’accès"
        description="L’application ne pourra plus renouveler ses jetons. Les jetons d’accès déjà émis restent valides jusqu’à leur expiration courte."
        confirmLabel="Révoquer"
        confirmVariant="danger"
        isConfirming={isRevoking}
        onConfirm={() => void handleRevoke()}
      />
    </div>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString('fr-FR');
}
