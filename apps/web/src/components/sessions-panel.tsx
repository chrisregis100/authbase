'use client';

import {
  ListSessionsResponseSchema,
  RevokeSessionsResponseSchema,
  type AccountSession,
} from '@authbase/contracts';
import {
  Badge,
  Button,
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  List,
  ListItem,
  Spinner,
} from '@authbase/ui';
import { useEffect, useState } from 'react';

import { apiDelete, apiGet } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';

export function SessionsPanel() {
  const [sessions, setSessions] = useState<AccountSession[]>([]);
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [isLoading, setIsLoading] = useState(true);
  const [pendingId, setPendingId] = useState<string | undefined>();
  const [confirmOthers, setConfirmOthers] = useState(false);
  const [isRevokingOthers, setIsRevokingOthers] = useState(false);

  const load = async () => {
    const result = await apiGet('/api/v1/account/sessions', (value) =>
      ListSessionsResponseSchema.parse(value),
    );
    if (!result.ok) {
      if (result.status === 401) {
        window.location.assign('/login?returnTo=/account/sessions');
        return;
      }
      setFormError(apiErrorMessage(result.error, result.status));
      setRequestId(requestIdOf(result.error, result.status));
      return;
    }
    setSessions(result.data.items);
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

  const handleRevoke = async (session: AccountSession) => {
    setPendingId(session.id);
    setFormError(undefined);
    try {
      const result = await apiDelete(`/api/v1/account/sessions/${session.id}`, () => undefined);
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      if (session.isCurrent) {
        window.location.assign('/login');
        return;
      }
      await load();
    } finally {
      setPendingId(undefined);
    }
  };

  const handleRevokeOthers = async () => {
    setIsRevokingOthers(true);
    setFormError(undefined);
    try {
      const result = await apiDelete('/api/v1/account/sessions?scope=others', (value) =>
        RevokeSessionsResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setConfirmOthers(false);
      await load();
    } finally {
      setIsRevokingOthers(false);
    }
  };

  if (isLoading) {
    return <Spinner label="Chargement des sessions" />;
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">Sessions actives</h2>
        <Button
          type="button"
          variant="outline"
          disabled={sessions.filter((session) => !session.isCurrent).length === 0}
          onClick={() => {
            setConfirmOthers(true);
          }}
        >
          Déconnecter tous les autres appareils
        </Button>
      </div>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {sessions.length === 0 ? (
        <EmptyState
          title="Aucune session active"
          description="Reconnectez-vous pour ouvrir une session."
        />
      ) : (
        <List>
          {sessions.map((session) => (
            <ListItem key={session.id}>
              <div className="flex min-w-0 flex-col gap-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-medium">{session.deviceLabel}</p>
                  {session.isCurrent ? <Badge>Session actuelle</Badge> : null}
                </div>
                <p className="text-sm text-muted-foreground">
                  {session.ipAddress ?? 'IP inconnue'} · {amrLabel(session.amr)} · dernière activité{' '}
                  {formatDate(session.lastActiveAt)}
                </p>
              </div>
              <Button
                type="button"
                variant="outline"
                disabled={pendingId === session.id}
                onClick={() => void handleRevoke(session)}
              >
                Déconnecter
              </Button>
            </ListItem>
          ))}
        </List>
      )}
      <ConfirmDialog
        open={confirmOthers}
        onOpenChange={setConfirmOthers}
        title="Déconnecter les autres appareils"
        description="Les autres sessions seront révoquées. Cette session restera active."
        confirmLabel="Déconnecter"
        confirmVariant="destructive"
        isConfirming={isRevokingOthers}
        onConfirm={() => void handleRevokeOthers()}
      />
    </div>
  );
}

function amrLabel(amr: readonly string[]): string {
  if (amr.includes('otp') || amr.includes('hwk')) {
    return 'Mot de passe + 2FA';
  }
  return 'Mot de passe';
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString('fr-FR');
}
