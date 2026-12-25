'use client';

import {
  ForgotPasswordRequestSchema,
  ForgotPasswordResponseSchema,
  InteractionUidSchema,
} from '@authbase/contracts';
import { Alert, AlertDescription, Button, ErrorBanner, FormField, Input } from '@authbase/ui';
import Link from 'next/link';
import { useState, type SyntheticEvent } from 'react';

import { AuthShell } from '@/components/auth-shell';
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
          <Alert>
            <AlertDescription>{FORGOT_PASSWORD_ACCEPTED_MESSAGE}</AlertDescription>
          </Alert>
          <Link className="text-sm underline underline-offset-4" href={`/login${query}`}>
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
          <FormField id="forgot-email" label="Email" required>
            <Input
              id="forgot-email"
              name="email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(event) => {
                setEmail(event.target.value);
              }}
            />
          </FormField>
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? 'Envoi…' : 'Envoyer le lien'}
          </Button>
          <p className="text-sm">
            <Link className="underline underline-offset-4" href={`/login${query}`}>
              Retour à la connexion
            </Link>
          </p>
        </form>
      )}
    </AuthShell>
  );
}
