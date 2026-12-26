'use client';

import {
  InteractionUidSchema,
  RegisterRequestSchema,
  RegisterResponseSchema,
} from '@authbase/contracts';
import { Button, Link } from '@heroui/react';
import { useState, type SyntheticEvent } from 'react';

import { AuthShell } from '@/components/auth-shell';
import { FormField } from '@/components/form-field';
import { PasswordField } from '@/components/password-field';
import { ErrorBanner, StatusAlert } from '@/components/status-alert';
import { apiPost } from '@/lib/api-client';
import { apiErrorMessage, passwordPolicyMessage, requestIdOf } from '@/lib/form-errors';
import { REGISTER_ACCEPTED_MESSAGE } from '@/lib/messages';
import { interactionQuery } from '@/lib/safe-redirect';

interface RegisterFormProps {
  interactionUid?: string;
}

export function RegisterForm({ interactionUid }: RegisterFormProps) {
  const parsedUid =
    interactionUid === undefined ? undefined : InteractionUidSchema.safeParse(interactionUid);
  const uid = parsedUid?.success === true ? parsedUid.data : undefined;
  const query = interactionQuery(uid);

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [accepted, setAccepted] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);

    const parsed = RegisterRequestSchema.safeParse({ name, email, password });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }
    const policy = passwordPolicyMessage(parsed.data.password, parsed.data.email);
    if (policy !== undefined) {
      setFormError(policy);
      return;
    }

    setIsSubmitting(true);
    try {
      const result = await apiPost('/api/v1/auth/register', parsed.data, (value) =>
        RegisterResponseSchema.parse(value),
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
    <AuthShell title="Créer un compte" description="Inscription AuthBase.">
      {accepted ? (
        <div className="flex flex-col gap-4">
          <StatusAlert>{REGISTER_ACCEPTED_MESSAGE}</StatusAlert>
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
            id="register-name"
            label="Nom"
            name="name"
            autoComplete="name"
            value={name}
            required
            onChange={setName}
          />
          <FormField
            id="register-email"
            label="Email"
            name="email"
            type="email"
            autoComplete="email"
            value={email}
            required
            onChange={setEmail}
          />
          <PasswordField
            id="register-password"
            label="Mot de passe"
            name="password"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
          />
          <Button type="submit" fullWidth isDisabled={isSubmitting} isPending={isSubmitting}>
            {isSubmitting ? 'Création…' : 'Créer le compte'}
          </Button>
          <p className="text-sm">
            <Link href={`/login${query}`} className="text-accent underline">
              Déjà un compte ? Se connecter
            </Link>
          </p>
        </form>
      )}
    </AuthShell>
  );
}
