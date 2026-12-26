'use client';

import {
  ResendVerificationRequestSchema,
  VerifyEmailRequestSchema,
  VerifyEmailResponseSchema,
} from '@authbase/contracts';
import { Button, Link } from '@heroui/react';
import { useEffect, useState, type SyntheticEvent } from 'react';

import { AuthShell } from '@/components/auth-shell';
import { FormField } from '@/components/form-field';
import { LoadingState } from '@/components/loading-state';
import { ErrorBanner, StatusAlert } from '@/components/status-alert';
import { apiPost } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { RESEND_VERIFICATION_ACCEPTED_MESSAGE } from '@/lib/messages';

interface VerifyEmailPanelProps {
  token?: string;
}

export function VerifyEmailPanel({ token }: VerifyEmailPanelProps) {
  const [status, setStatus] = useState<'idle' | 'verifying' | 'verified' | 'invalid'>(
    token ? 'verifying' : 'idle',
  );
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [email, setEmail] = useState('');
  const [resent, setResent] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (token === undefined || token.length === 0) {
      return;
    }
    const parsed = VerifyEmailRequestSchema.safeParse({ token });
    if (!parsed.success) {
      setStatus('invalid');
      return;
    }

    let cancelled = false;
    async function verify(): Promise<void> {
      const result = await apiPost('/api/v1/auth/verify-email', parsed.data, (value) =>
        VerifyEmailResponseSchema.parse(value),
      );
      if (cancelled) {
        return;
      }
      if (!result.ok) {
        setStatus('invalid');
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setStatus('verified');
    }
    void verify();
    return () => {
      cancelled = true;
    };
  }, [token]);

  const handleResend = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    const parsed = ResendVerificationRequestSchema.safeParse(email.length > 0 ? { email } : {});
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }
    setIsSubmitting(true);
    try {
      const result = await apiPost(
        '/api/v1/auth/resend-verification',
        parsed.data,
        () => undefined,
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setResent(true);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthShell title="Vérification de l’email">
      {status === 'verifying' ? <LoadingState label="Vérification en cours" /> : null}
      {status === 'verified' ? (
        <div className="flex flex-col gap-4">
          <StatusAlert status="success">Votre adresse email est vérifiée.</StatusAlert>
          <Link href="/login" className="text-accent underline">
            Se connecter
          </Link>
        </div>
      ) : null}
      {status === 'invalid' || status === 'idle' ? (
        <div className="flex flex-col gap-4">
          {status === 'invalid' ? (
            <ErrorBanner requestId={requestId}>
              {formError ?? 'Le lien est invalide ou expiré.'}
            </ErrorBanner>
          ) : (
            <p className="text-sm">Saisissez votre email pour renvoyer le lien de vérification.</p>
          )}
          {resent ? (
            <StatusAlert>{RESEND_VERIFICATION_ACCEPTED_MESSAGE}</StatusAlert>
          ) : (
            <form
              className="flex flex-col gap-4"
              onSubmit={(event) => void handleResend(event)}
              noValidate
            >
              {formError && status !== 'invalid' ? <ErrorBanner>{formError}</ErrorBanner> : null}
              <FormField
                id="verify-email"
                label="Email"
                name="email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={setEmail}
              />
              <Button type="submit" fullWidth isDisabled={isSubmitting} isPending={isSubmitting}>
                Renvoyer l’email
              </Button>
            </form>
          )}
        </div>
      ) : null}
    </AuthShell>
  );
}
