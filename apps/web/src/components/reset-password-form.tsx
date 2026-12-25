'use client';

import { ResetPasswordRequestSchema, ResetPasswordResponseSchema } from '@authbase/contracts';
import { Alert, AlertDescription, Button, ErrorBanner } from '@authbase/ui';
import Link from 'next/link';
import { useState, type SyntheticEvent } from 'react';

import { AuthShell } from '@/components/auth-shell';
import { PasswordField } from '@/components/password-field';
import { apiPost } from '@/lib/api-client';
import { apiErrorMessage, passwordPolicyMessage, requestIdOf } from '@/lib/form-errors';

interface ResetPasswordFormProps {
  token?: string;
}

export function ResetPasswordForm({ token }: ResetPasswordFormProps) {
  const [password, setPassword] = useState('');
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [done, setDone] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);

    if (token === undefined || token.length === 0) {
      setFormError('Le lien est invalide ou expiré.');
      return;
    }

    const parsed = ResetPasswordRequestSchema.safeParse({ token, newPassword: password });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }
    const policy = passwordPolicyMessage(parsed.data.newPassword);
    if (policy !== undefined) {
      setFormError(policy);
      return;
    }

    setIsSubmitting(true);
    try {
      const result = await apiPost('/api/v1/auth/reset-password', parsed.data, (value) =>
        ResetPasswordResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setDone(true);
    } finally {
      setIsSubmitting(false);
    }
  };

  if (token === undefined || token.length === 0) {
    return (
      <AuthShell title="Réinitialiser le mot de passe">
        <p className="text-sm">Le lien est invalide ou expiré.</p>
        <p className="mt-4 text-sm">
          <Link className="underline underline-offset-4" href="/forgot-password">
            Demander un nouveau lien
          </Link>
        </p>
      </AuthShell>
    );
  }

  return (
    <AuthShell title="Réinitialiser le mot de passe">
      {done ? (
        <div className="flex flex-col gap-4">
          <Alert variant="success">
            <AlertDescription>
              Votre mot de passe a été mis à jour. Vous pouvez vous connecter.
            </AlertDescription>
          </Alert>
          <Link className="text-sm underline underline-offset-4" href="/login">
            Se connecter
          </Link>
        </div>
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => void handleSubmit(event)}
          noValidate
        >
          {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
          <PasswordField
            id="reset-password"
            label="Nouveau mot de passe"
            name="newPassword"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
          />
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? 'Enregistrement…' : 'Enregistrer'}
          </Button>
        </form>
      )}
    </AuthShell>
  );
}
