'use client';

import {
  GetProfileResponseSchema,
  UpdateProfileRequestSchema,
  UpdateProfileResponseSchema,
} from '@authbase/contracts';
import {
  Alert,
  AlertDescription,
  Button,
  ErrorBanner,
  FormField,
  Input,
  Spinner,
} from '@authbase/ui';
import { useEffect, useState, type SyntheticEvent } from 'react';

import { useAccount } from '@/components/account-frame';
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
    return <Spinner label="Chargement du profil" />;
  }

  return (
    <form className="flex max-w-lg flex-col gap-4" onSubmit={(event) => void handleSubmit(event)}>
      <h2 className="text-lg font-semibold">Profil</h2>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {success ? (
        <Alert variant="success">
          <AlertDescription>{success}</AlertDescription>
        </Alert>
      ) : null}
      <FormField id="profile-email" label="Email">
        <Input id="profile-email" value={email} readOnly />
      </FormField>
      <FormField id="profile-name" label="Nom" required>
        <Input
          id="profile-name"
          name="name"
          value={name}
          onChange={(event) => {
            setName(event.target.value);
          }}
        />
      </FormField>
      <FormField
        id="profile-avatar"
        label="URL de l’avatar"
        hint="URL HTTPS uniquement. Laissez vide pour supprimer l’avatar."
      >
        <Input
          id="profile-avatar"
          name="avatarUrl"
          type="url"
          value={avatarUrl}
          onChange={(event) => {
            setAvatarUrl(event.target.value);
          }}
        />
      </FormField>
      <p className="text-sm text-muted-foreground">
        Rôle : {role === 'admin' ? 'administrateur' : 'utilisateur'}
      </p>
      <p className="text-sm text-muted-foreground">Compte créé le {formatDate(createdAt)}</p>
      <Button type="submit" disabled={isSubmitting}>
        {isSubmitting ? 'Enregistrement…' : 'Enregistrer'}
      </Button>
    </form>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString('fr-FR');
}
