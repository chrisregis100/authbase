'use client';

import {
  ForgotPasswordRequestSchema,
  ForgotPasswordResponseSchema,
  InteractionUidSchema,
} from '@authbase/contracts';
import { Button, Link } from '@heroui/react';
import { useState, type SyntheticEvent } from 'react';

import { AuthShell } from '@/components/auth-shell';
import { FormField } from '@/components/form-field';
import { ErrorBanner, StatusAlert } from '@/components/status-alert';
import { apiPost } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { FORGOT_PASSWORD_ACCEPTED_MESSAGE } from '@/lib/messages';
import { interactionQuery } from '@/lib/safe-redirect';

interface ForgotPasswordFormProps {
  interactionUid?: string;
}

export function ForgotPasswordForm({ interactionUid }: ForgotPasswordFormProps) {
  const parsedUid =
    interactionUid === undefined ? undefined : InteractionUidSchema.safeParse(interactionUid);
  const uid = parsedUid?.success === true ? parsedUid.data : undefined;
  const query = interactionQuery(uid);

  const [email, setEmail] = useState('');
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [accepted, setAccepted] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);

    const parsed = ForgotPasswordRequestSchema.safeParse({ email });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }

    setIsSubmitting(true);
    try {
      const result = await apiPost('/api/v1/auth/forgot-password', parsed.data, (value) =>
        ForgotPasswordResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setAccepted(true);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthShell title="Mot de passe oublié">
      {accepted ? (
        <div className="flex flex-col gap-4">
          <StatusAlert>{FORGOT_PASSWORD_ACCEPTED_MESSAGE}</StatusAlert>
          <Link href={`/login${query}`} className="text-accent underline">
            Retour à la connexion
          </Link>
        </div>
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => void handleSubmit(event)}
          noValidate
        >
          {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
          <FormField
            id="forgot-email"
            label="Email"
            name="email"
            type="email"
            autoComplete="email"
            value={email}
            required
            onChange={setEmail}
          />
          <Button type="submit" fullWidth isDisabled={isSubmitting} isPending={isSubmitting}>
            {isSubmitting ? 'Envoi…' : 'Envoyer le lien'}
          </Button>
          <p className="text-sm">
            <Link href={`/login${query}`} className="text-accent underline">
              Retour à la connexion
            </Link>
          </p>
        </form>
      )}
    </AuthShell>
  );
}
