'use client';

import {
  GetInteractionResponseSchema,
  GetSessionResponseSchema,
  InteractionAbortResponseSchema,
  InteractionConsentRequestSchema,
  InteractionConsentResponseSchema,
  InteractionUidSchema,
  type GetInteractionResponse,
} from '@authbase/contracts';
import { Button, Chip } from '@heroui/react';
import { useEffect, useState } from 'react';

import { AuthShell } from '@/components/auth-shell';
import { ClientBanner } from '@/components/client-banner';
import { InterruptedLogin } from '@/components/interrupted-login';
import { LoadingState } from '@/components/loading-state';
import { ErrorBanner, StatusAlert } from '@/components/status-alert';
import { apiGet, apiPost, refreshCsrfToken } from '@/lib/api-client';
import { approvedConsentScopes, scopeDescription, scopeLabel } from '@/lib/consent-scopes';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { loginHref, isSafeInteractionResume } from '@/lib/safe-redirect';

interface ConsentFormProps {
  interactionUid?: string;
}

type ConsentScreen = 'loading' | 'form' | 'interrupted' | 'unverified';

export function ConsentForm({ interactionUid }: ConsentFormProps) {
  const parsedUid =
    interactionUid === undefined ? undefined : InteractionUidSchema.safeParse(interactionUid);
  const uid = parsedUid?.success === true ? parsedUid.data : undefined;
  const invalidInteraction = uid === undefined;

  const [screen, setScreen] = useState<ConsentScreen>(
    invalidInteraction ? 'interrupted' : 'loading',
  );
  const [interaction, setInteraction] = useState<GetInteractionResponse | undefined>();
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (uid === undefined) {
      setScreen('interrupted');
      return;
    }

    const interactionId = uid;
    let cancelled = false;
    const stopped = () => cancelled;

    async function load(): Promise<void> {
      const session = await apiGet('/api/v1/auth/session', (value) =>
        GetSessionResponseSchema.parse(value),
      );
      if (stopped()) {
        return;
      }
      if (!session.ok || !session.data.authenticated) {
        window.location.assign(
          loginHref(`/consent?interaction=${encodeURIComponent(interactionId)}`, interactionId),
        );
        return;
      }

      const result = await apiGet(`/api/v1/interactions/${interactionId}`, (value) =>
        GetInteractionResponseSchema.parse(value),
      );
      if (stopped()) {
        return;
      }
      if (!result.ok) {
        if (result.status === 404 || result.status === 410) {
          setScreen('interrupted');
          return;
        }
        if (result.status === 401) {
          window.location.assign(
            loginHref(`/consent?interaction=${encodeURIComponent(interactionId)}`, interactionId),
          );
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        setScreen('form');
        return;
      }
      if (result.data.prompt.name === 'login') {
        window.location.assign(`/login?interaction=${encodeURIComponent(interactionId)}`);
        return;
      }
      if (result.data.user === undefined) {
        window.location.assign(
          loginHref(`/consent?interaction=${encodeURIComponent(interactionId)}`, interactionId),
        );
        return;
      }
      if (!result.data.user.emailVerified) {
        setInteraction(result.data);
        setScreen('unverified');
        return;
      }
      setInteraction(result.data);
      setScreen('form');
    }

    void load();
    return () => {
      cancelled = true;
    };
  }, [invalidInteraction, uid]);

  const handleAuthorize = async () => {
    if (uid === undefined || interaction === undefined) {
      return;
    }
    setFormError(undefined);
    setRequestId(undefined);
    const parsed = InteractionConsentRequestSchema.safeParse({
      approvedScopes: approvedConsentScopes(interaction.requestedScopes),
    });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }
    setIsSubmitting(true);
    try {
      const result = await apiPost(`/api/v1/interactions/${uid}/consent`, parsed.data, (value) =>
        InteractionConsentResponseSchema.parse(value),
      );
      if (!result.ok) {
        if (result.status === 404 || result.status === 410) {
          setScreen('interrupted');
          return;
        }
        if (result.status === 401) {
          window.location.assign(loginHref(`/consent?interaction=${encodeURIComponent(uid)}`, uid));
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      if (isSafeInteractionResume(result.data.redirectTo)) {
        window.location.assign(result.data.redirectTo);
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleAbort = async () => {
    if (uid === undefined) {
      return;
    }
    setIsSubmitting(true);
    try {
      const result = await apiPost(`/api/v1/interactions/${uid}/abort`, {}, (value) =>
        InteractionAbortResponseSchema.parse(value),
      );
      if (!result.ok) {
        if (result.status === 404 || result.status === 410) {
          setScreen('interrupted');
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        return;
      }
      if (isSafeInteractionResume(result.data.redirectTo)) {
        window.location.assign(result.data.redirectTo);
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSwitchAccount = async () => {
    if (uid === undefined) {
      return;
    }
    setIsSubmitting(true);
    try {
      await apiPost('/api/v1/auth/logout', {}, () => undefined);
      await refreshCsrfToken().catch(() => undefined);
      window.location.assign(`/login?interaction=${encodeURIComponent(uid)}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  if (screen === 'interrupted') {
    return <InterruptedLogin />;
  }

  if (screen === 'loading') {
    return (
      <AuthShell title="Autorisation">
        <LoadingState label="Chargement de la demande" />
      </AuthShell>
    );
  }

  if (screen === 'unverified' && interaction !== undefined) {
    return (
      <AuthShell
        title="Vérifiez votre adresse email"
        banner={<ClientBanner client={interaction.client} />}
      >
        <p className="text-sm leading-relaxed">
          Votre adresse email n’est pas encore vérifiée. Vous ne pouvez pas autoriser cette
          application tant que la vérification n’est pas terminée.
        </p>
      </AuthShell>
    );
  }

  if (interaction === undefined) {
    return (
      <AuthShell title="Autorisation">
        {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      </AuthShell>
    );
  }

  const newScopes = interaction.requestedScopes.filter((scope) => !scope.alreadyGranted);
  const grantedScopes = interaction.requestedScopes.filter((scope) => scope.alreadyGranted);
  const isIncremental = grantedScopes.length > 0 && newScopes.length > 0;

  return (
    <AuthShell
      title="Autoriser l’application"
      description="Vérifiez l’application et les autorisations demandées."
      banner={<ClientBanner client={interaction.client} />}
    >
      <div className="flex flex-col gap-4">
        {interaction.user ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-border px-3 py-2">
            <p className="text-sm">
              Connecté en tant que <span className="font-medium">{interaction.user.email}</span>
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              isDisabled={isSubmitting}
              onPress={() => void handleSwitchAccount()}
            >
              Changer de compte
            </Button>
          </div>
        ) : null}
        {interaction.client.isFirstParty ? (
          <p className="flex flex-wrap items-center gap-2 text-sm text-muted">
            <Chip size="sm" variant="soft" color="accent">
              Officielle
            </Chip>
            Cette application appartient à l’écosystème AuthBase.
          </p>
        ) : null}
        {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
        {isIncremental ? (
          <>
            <ScopeGroup title="Nouvelles permissions demandées" scopes={newScopes} />
            <ScopeGroup title="Déjà autorisées" scopes={grantedScopes} />
          </>
        ) : (
          <ScopeGroup title="Autorisations demandées" scopes={interaction.requestedScopes} />
        )}
        <div className="flex flex-col gap-2 sm:flex-row">
          <Button
            type="button"
            variant="outline"
            className="w-full sm:flex-1"
            isDisabled={isSubmitting}
            onPress={() => void handleAbort()}
          >
            Refuser
          </Button>
          <Button
            type="button"
            className="w-full sm:flex-1"
            isDisabled={isSubmitting}
            isPending={isSubmitting}
            onPress={() => void handleAuthorize()}
          >
            {isSubmitting ? 'Autorisation…' : 'Autoriser'}
          </Button>
        </div>
        <StatusAlert>
          Autoriser accorde toutes les permissions demandées. Vous pourrez révoquer cet accès depuis
          votre compte.
        </StatusAlert>
      </div>
    </AuthShell>
  );
}

function ScopeGroup({
  title,
  scopes,
}: {
  title: string;
  scopes: GetInteractionResponse['requestedScopes'];
}) {
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-sm font-semibold">{title}</h2>
      <ul className="flex flex-col gap-2">
        {scopes.map((scope) => (
          <li key={scope.name} className="rounded-2xl border border-border px-3 py-2">
            <p className="text-sm font-medium">{scopeLabel(scope.name) || scope.label}</p>
            <p className="text-sm text-muted">
              {scopeDescription(scope.name) || scope.description}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}
