'use client';

import {
  GetProfileResponseSchema,
  UpdateProfileRequestSchema,
  UpdateProfileResponseSchema,
} from '@authbase/contracts';
import { Button, Card } from '@heroui/react';
import { useEffect, useState, type SyntheticEvent } from 'react';

import { useAccount } from '@/components/account-frame';
import { FormField } from '@/components/form-field';
import { LoadingState } from '@/components/loading-state';
import { ErrorBanner, StatusAlert } from '@/components/status-alert';
import { apiGet, apiPatch } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';

export function ProfileForm() {
  const { reload } = useAccount();
  const [name, setName] = useState('');
  const [avatarUrl, setAvatarUrl] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('');
  const [createdAt, setCreatedAt] = useState('');
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [success, setSuccess] = useState<string | undefined>();
  const [isLoading, setIsLoading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function load(): Promise<void> {
      const result = await apiGet('/api/v1/account/profile', (value) =>
        GetProfileResponseSchema.parse(value),
      );
      if (cancelled) {
        return;
      }
      if (!result.ok) {
        if (result.status === 401) {
          window.location.assign('/login?returnTo=/account/profile');
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        setIsLoading(false);
        return;
      }
      setName(result.data.name);
      setAvatarUrl(result.data.avatarUrl ?? '');
      setEmail(result.data.email);
      setRole(result.data.role);
      setCreatedAt(result.data.createdAt);
      setIsLoading(false);
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);
    setSuccess(undefined);
    const parsed = UpdateProfileRequestSchema.safeParse({
      name,
      avatarUrl: avatarUrl.trim().length === 0 ? null : avatarUrl.trim(),
    });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }
    setIsSubmitting(true);
    try {
      const result = await apiPatch('/api/v1/account/profile', parsed.data, (value) =>
        UpdateProfileResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setName(result.data.name);
      setAvatarUrl(result.data.avatarUrl ?? '');
      setSuccess('Profil mis à jour.');
      await reload();
    } finally {
      setIsSubmitting(false);
    }
  };

  if (isLoading) {
    return <LoadingState label="Chargement du profil" />;
  }

  return (
    <Card className="w-full">
      <Card.Header>
        <h2 className="text-lg font-semibold">Profil</h2>
      </Card.Header>
      <Card.Content>
        <form className="flex flex-col gap-4" onSubmit={(event) => void handleSubmit(event)}>
          {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
          {success ? <StatusAlert status="success">{success}</StatusAlert> : null}
          <FormField id="profile-email" label="Email" value={email} readOnly />
          <FormField
            id="profile-name"
            label="Nom"
            name="name"
            value={name}
            required
            onChange={setName}
          />
          <FormField
            id="profile-avatar"
            label="URL de l’avatar"
            name="avatarUrl"
            type="url"
            hint="URL HTTPS uniquement. Laissez vide pour supprimer l’avatar."
            value={avatarUrl}
            onChange={setAvatarUrl}
          />
          <p className="text-sm text-muted">
            Rôle : {role === 'admin' ? 'administrateur' : 'utilisateur'}
          </p>
          <p className="text-sm text-muted">Compte créé le {formatDate(createdAt)}</p>
          <Button type="submit" isDisabled={isSubmitting} isPending={isSubmitting}>
            {isSubmitting ? 'Enregistrement…' : 'Enregistrer'}
          </Button>
        </form>
      </Card.Content>
    </Card>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString('fr-FR');
}
