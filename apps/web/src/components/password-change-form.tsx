'use client';

import { ChangePasswordRequestSchema, ChangePasswordResponseSchema } from '@authbase/contracts';
import { Alert, AlertDescription, Button, ErrorBanner } from '@authbase/ui';
import { useState, type SyntheticEvent } from 'react';

import { useAccount } from '@/components/account-frame';
import { PasswordField } from '@/components/password-field';
import { apiPost, refreshCsrfToken } from '@/lib/api-client';
import { apiErrorMessage, passwordPolicyMessage, requestIdOf } from '@/lib/form-errors';

export function PasswordChangeForm() {
  const { user } = useAccount();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [success, setSuccess] = useState<string | undefined>();
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);
    setSuccess(undefined);

    const policy = passwordPolicyMessage(newPassword, user.email);
    if (policy !== undefined) {
      setFormError(policy);
      return;
    }
    if (newPassword === currentPassword) {
      setFormError('Le nouveau mot de passe doit être différent de l’actuel.');
      return;
    }

    const parsed = ChangePasswordRequestSchema.safeParse({ currentPassword, newPassword });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }

    setIsSubmitting(true);
    try {
      const result = await apiPost('/api/v1/account/password', parsed.data, (value) =>
        ChangePasswordResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      await refreshCsrfToken().catch(() => undefined);
      setCurrentPassword('');
      setNewPassword('');
      setSuccess(
        `Mot de passe mis à jour. ${String(result.data.revokedOtherSessionsCount)} autre(s) session(s) révoquée(s).`,
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <form className="flex max-w-lg flex-col gap-4" onSubmit={(event) => void handleSubmit(event)}>
      <h2 className="text-lg font-semibold">Sécurité</h2>
      <p className="text-sm text-muted-foreground">
        Le changement de mot de passe révoque les autres sessions et les jetons de rafraîchissement.
      </p>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {success ? (
        <Alert variant="success">
          <AlertDescription>{success}</AlertDescription>
        </Alert>
      ) : null}
      <PasswordField
        id="current-password"
        label="Mot de passe actuel"
        name="currentPassword"
        autoComplete="current-password"
        value={currentPassword}
        onChange={setCurrentPassword}
      />
      <PasswordField
        id="new-password"
        label="Nouveau mot de passe"
        name="newPassword"
        autoComplete="new-password"
        value={newPassword}
        onChange={setNewPassword}
      />
      <Button type="submit" disabled={isSubmitting}>
        {isSubmitting ? 'Mise à jour…' : 'Changer le mot de passe'}
      </Button>
    </form>
  );
}
