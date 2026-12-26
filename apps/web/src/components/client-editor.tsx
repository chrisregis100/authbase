'use client';

import {
  CreateClientRequestSchema,
  CreateClientResponseSchema,
  GetClientResponseSchema,
  GRANT_TYPES,
  RotateClientSecretResponseSchema,
  SCOPES,
  UpdateClientRequestSchema,
  UpdateClientResponseSchema,
  UuidV7Schema,
  type ClientType,
  type GrantType,
  type OAuthClient,
  type Scope,
} from '@authbase/contracts';
import { Button, Card } from '@heroui/react';
import { useEffect, useState, type SyntheticEvent } from 'react';

import { ButtonLink } from '@/components/button-link';
import { CheckboxField } from '@/components/checkbox-field';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { FormField } from '@/components/form-field';
import { LoadingState } from '@/components/loading-state';
import { NativeField, NativeSelect } from '@/components/native-select';
import { SecretOnceDialog } from '@/components/secret-once-dialog';
import { ErrorBanner, StatusAlert } from '@/components/status-alert';
import { UriListField } from '@/components/uri-list-field';
import { apiDelete, apiGet, apiPatch, apiPost } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { firstUriListError, redirectUriError } from '@/lib/redirect-uri';

interface ClientEditorProps {
  clientPk?: string;
}

interface ClientFormState {
  name: string;
  description: string;
  logoUrl: string;
  clientType: ClientType;
  isFirstParty: boolean;
  requireConsent: boolean;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri: string;
  allowedScopes: Scope[];
  grantTypes: GrantType[];
  status: OAuthClient['status'];
  revokeActiveTokens: boolean;
}

const EMPTY_FORM: ClientFormState = {
  name: '',
  description: '',
  logoUrl: '',
  clientType: 'confidential',
  isFirstParty: false,
  requireConsent: true,
  redirectUris: [''],
  postLogoutRedirectUris: [''],
  backchannelLogoutUri: '',
  allowedScopes: ['openid'],
  grantTypes: ['authorization_code'],
  status: 'active',
  revokeActiveTokens: false,
};

export function ClientEditor({ clientPk }: ClientEditorProps) {
  const isCreate = clientPk === undefined;
  const parsedId = clientPk === undefined ? undefined : UuidV7Schema.safeParse(clientPk);
  const clientId = parsedId?.success === true ? parsedId.data : undefined;

  const [form, setForm] = useState<ClientFormState>(EMPTY_FORM);
  const [original, setOriginal] = useState<OAuthClient | undefined>();
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [success, setSuccess] = useState<string | undefined>();
  const [isLoading, setIsLoading] = useState(!isCreate);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [secret, setSecret] = useState<{ clientId: string; clientSecret: string } | undefined>();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [isRotating, setIsRotating] = useState(false);

  useEffect(() => {
    if (isCreate) {
      return;
    }
    if (clientId === undefined) {
      setFormError('Client introuvable.');
      setIsLoading(false);
      return;
    }
    let cancelled = false;
    async function load(): Promise<void> {
      const result = await apiGet(`/api/v1/admin/clients/${clientId}`, (value) =>
        GetClientResponseSchema.parse(value),
      );
      if (cancelled) {
        return;
      }
      if (!result.ok) {
        if (result.status === 401) {
          window.location.assign(`/login?returnTo=/admin/clients/${clientId}`);
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        setIsLoading(false);
        return;
      }
      setOriginal(result.data.client);
      setForm(formFromClient(result.data.client));
      setIsLoading(false);
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [clientId, isCreate]);

  const update = <K extends keyof ClientFormState>(key: K, value: ClientFormState[K]) => {
    setForm((current) => ({ ...current, [key]: value }));
  };

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);
    setSuccess(undefined);

    const redirectUris = compactUris(form.redirectUris);
    const postLogoutRedirectUris = compactUris(form.postLogoutRedirectUris);
    const uriError =
      firstUriListError(redirectUris, true) ?? firstUriListError(postLogoutRedirectUris, false);
    if (uriError !== undefined) {
      setFormError(uriError);
      return;
    }
    if (form.backchannelLogoutUri.trim().length > 0) {
      const backchannelError = redirectUriError(form.backchannelLogoutUri);
      if (backchannelError !== undefined) {
        setFormError(backchannelError);
        return;
      }
    }
    if (!form.isFirstParty && !form.requireConsent) {
      setFormError('Un client tiers doit conserver le consentement obligatoire.');
      return;
    }

    setIsSubmitting(true);
    try {
      if (isCreate) {
        const parsed = CreateClientRequestSchema.safeParse({
          name: form.name,
          description: emptyToNull(form.description),
          logoUrl: emptyToNull(form.logoUrl),
          clientType: form.clientType,
          isFirstParty: form.isFirstParty,
          requireConsent: form.requireConsent,
          redirectUris,
          postLogoutRedirectUris,
          backchannelLogoutUri: emptyToNull(form.backchannelLogoutUri),
          allowedScopes: form.allowedScopes,
          grantTypes: form.grantTypes,
        });
        if (!parsed.success) {
          setFormError('Les données soumises sont invalides.');
          return;
        }
        const result = await apiPost('/api/v1/admin/clients', parsed.data, (value) =>
          CreateClientResponseSchema.parse(value),
        );
        if (!result.ok) {
          setFormError(apiErrorMessage(result.error, result.status));
          setRequestId(requestIdOf(result.error, result.status));
          return;
        }
        setOriginal(result.data.client);
        if (result.data.clientSecret !== undefined) {
          setSecret({
            clientId: result.data.client.clientId,
            clientSecret: result.data.clientSecret,
          });
        } else {
          window.location.assign(`/admin/clients/${result.data.client.id}`);
        }
        return;
      }

      if (original === undefined) {
        return;
      }
      const patch = buildPatch(original, form, redirectUris, postLogoutRedirectUris);
      const parsed = UpdateClientRequestSchema.safeParse(patch);
      if (!parsed.success) {
        setFormError('Les données soumises sont invalides.');
        return;
      }
      const result = await apiPatch(`/api/v1/admin/clients/${original.id}`, parsed.data, (value) =>
        UpdateClientResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setOriginal(result.data.client);
      setForm(formFromClient(result.data.client));
      setSuccess('Client mis à jour.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRotate = async () => {
    if (original === undefined) {
      return;
    }
    setIsRotating(true);
    setFormError(undefined);
    try {
      const result = await apiPost(
        `/api/v1/admin/clients/${original.id}/rotate-secret`,
        {},
        (value) => RotateClientSecretResponseSchema.parse(value),
      );
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setConfirmRotate(false);
      setSecret({ clientId: result.data.clientId, clientSecret: result.data.clientSecret });
    } finally {
      setIsRotating(false);
    }
  };

  const handleDelete = async () => {
    if (original === undefined) {
      return;
    }
    setIsDeleting(true);
    try {
      const result = await apiDelete(`/api/v1/admin/clients/${original.id}`, () => undefined);
      if (!result.ok) {
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      window.location.assign('/admin/clients');
    } finally {
      setIsDeleting(false);
    }
  };

  const handleSecretClose = () => {
    const createdId = original?.id;
    setSecret(undefined);
    if (isCreate && createdId !== undefined) {
      window.location.assign(`/admin/clients/${createdId}`);
    }
  };

  if (isLoading) {
    return <LoadingState label="Chargement du client" />;
  }

  return (
    <>
      <Card className="w-full">
        <Card.Content>
          <form className="flex flex-col gap-4" onSubmit={(event) => void handleSubmit(event)}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-lg font-semibold">
                {isCreate ? 'Nouveau client' : 'Modifier le client'}
              </h2>
              <ButtonLink href="/admin/clients" variant="outline" size="sm">
                Retour à la liste
              </ButtonLink>
            </div>
            {original ? <p className="font-mono text-sm text-muted">{original.clientId}</p> : null}
            {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
            {success ? <StatusAlert status="success">{success}</StatusAlert> : null}
            <FormField
              id="client-name"
              label="Nom"
              value={form.name}
              required
              onChange={(value) => {
                update('name', value);
              }}
            />
            <FormField
              id="client-description"
              label="Description"
              value={form.description}
              onChange={(value) => {
                update('description', value);
              }}
            />
            <FormField
              id="client-logo"
              label="URL du logo"
              hint="HTTPS uniquement."
              value={form.logoUrl}
              onChange={(value) => {
                update('logoUrl', value);
              }}
            />
            {isCreate ? (
              <NativeField id="client-type" label="Type">
                <NativeSelect
                  id="client-type"
                  value={form.clientType}
                  onChange={(event) => {
                    update(
                      'clientType',
                      event.target.value === 'public' ? 'public' : 'confidential',
                    );
                  }}
                >
                  <option value="confidential">Confidentiel</option>
                  <option value="public">Public</option>
                </NativeSelect>
              </NativeField>
            ) : (
              <p className="text-sm text-muted">Type : {form.clientType}</p>
            )}
            <CheckboxField
              isSelected={form.isFirstParty}
              onChange={(isFirstParty) => {
                setForm((current) => ({
                  ...current,
                  isFirstParty,
                  requireConsent: isFirstParty ? current.requireConsent : true,
                }));
              }}
            >
              Application first-party
            </CheckboxField>
            <CheckboxField
              isSelected={form.requireConsent}
              isDisabled={!form.isFirstParty}
              onChange={(value) => {
                update('requireConsent', value);
              }}
            >
              Consentement obligatoire
            </CheckboxField>
            <UriListField
              id="redirect-uris"
              label="URI de redirection"
              required
              hint="https:// obligatoire. http://localhost et http://127.0.0.1 seulement hors production. Aucun schéma privé ni joker."
              values={form.redirectUris}
              onChange={(values) => {
                update('redirectUris', values);
              }}
            />
            <UriListField
              id="post-logout-uris"
              label="URI de redirection après déconnexion"
              values={form.postLogoutRedirectUris}
              onChange={(values) => {
                update('postLogoutRedirectUris', values);
              }}
            />
            <FormField
              id="backchannel-logout"
              label="URI de déconnexion back-channel"
              value={form.backchannelLogoutUri}
              error={
                form.backchannelLogoutUri.trim().length === 0
                  ? undefined
                  : redirectUriError(form.backchannelLogoutUri)
              }
              onChange={(value) => {
                update('backchannelLogoutUri', value);
              }}
            />
            <fieldset className="flex flex-col gap-3">
              <legend className="mb-1 text-sm font-medium">Scopes autorisés</legend>
              {SCOPES.map((scope) => (
                <CheckboxField
                  key={scope}
                  isSelected={form.allowedScopes.includes(scope)}
                  isDisabled={scope === 'openid'}
                  onChange={(value) => {
                    update(
                      'allowedScopes',
                      toggleValue(form.allowedScopes, scope, value, 'openid'),
                    );
                  }}
                >
                  {scope}
                </CheckboxField>
              ))}
            </fieldset>
            <fieldset className="flex flex-col gap-3">
              <legend className="mb-1 text-sm font-medium">Grant types</legend>
              {GRANT_TYPES.map((grantType) => (
                <CheckboxField
                  key={grantType}
                  isSelected={form.grantTypes.includes(grantType)}
                  isDisabled={grantType === 'authorization_code'}
                  onChange={(value) => {
                    update(
                      'grantTypes',
                      toggleValue(form.grantTypes, grantType, value, 'authorization_code'),
                    );
                  }}
                >
                  {grantType}
                </CheckboxField>
              ))}
            </fieldset>
            {!isCreate ? (
              <>
                <NativeField id="client-status-edit" label="Statut">
                  <NativeSelect
                    id="client-status-edit"
                    value={form.status}
                    onChange={(event) => {
                      update('status', event.target.value === 'disabled' ? 'disabled' : 'active');
                    }}
                  >
                    <option value="active">Actif</option>
                    <option value="disabled">Désactivé</option>
                  </NativeSelect>
                </NativeField>
                <CheckboxField
                  id="revoke-tokens"
                  isSelected={form.revokeActiveTokens}
                  onChange={(value) => {
                    update('revokeActiveTokens', value);
                  }}
                >
                  Révoquer les jetons actifs
                </CheckboxField>
              </>
            ) : null}
            <div className="flex flex-col gap-3 pt-2 sm:flex-row sm:flex-wrap">
              <Button type="submit" isDisabled={isSubmitting} isPending={isSubmitting}>
                {isSubmitting ? 'Enregistrement…' : isCreate ? 'Créer le client' : 'Enregistrer'}
              </Button>
              {!isCreate && original?.clientType === 'confidential' ? (
                <Button
                  type="button"
                  variant="outline"
                  onPress={() => {
                    setConfirmRotate(true);
                  }}
                >
                  Faire tourner le secret
                </Button>
              ) : null}
              {!isCreate ? (
                <Button
                  type="button"
                  variant="danger"
                  onPress={() => {
                    setConfirmDelete(true);
                  }}
                >
                  Supprimer le client
                </Button>
              ) : null}
            </div>
          </form>
        </Card.Content>
      </Card>
      {secret ? (
        <SecretOnceDialog
          open
          clientId={secret.clientId}
          clientSecret={secret.clientSecret}
          onClose={handleSecretClose}
        />
      ) : null}
      <ConfirmDialog
        open={confirmRotate}
        onOpenChange={setConfirmRotate}
        title="Faire tourner le secret"
        description="L’ancien secret cessera immédiatement de fonctionner. Le nouveau secret ne sera affiché qu’une fois."
        confirmLabel="Faire tourner"
        isConfirming={isRotating}
        onConfirm={() => void handleRotate()}
      />
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title="Supprimer le client"
        description="Les consentements et jetons de rafraîchissement liés seront révoqués."
        confirmLabel="Supprimer"
        confirmVariant="danger"
        isConfirming={isDeleting}
        onConfirm={() => void handleDelete()}
      />
    </>
  );
}

function formFromClient(client: OAuthClient): ClientFormState {
  return {
    name: client.name,
    description: client.description ?? '',
    logoUrl: client.logoUrl ?? '',
    clientType: client.clientType,
    isFirstParty: client.isFirstParty,
    requireConsent: client.requireConsent,
    redirectUris: client.redirectUris.length > 0 ? [...client.redirectUris] : [''],
    postLogoutRedirectUris:
      client.postLogoutRedirectUris.length > 0 ? [...client.postLogoutRedirectUris] : [''],
    backchannelLogoutUri: client.backchannelLogoutUri ?? '',
    allowedScopes: client.allowedScopes.filter((scope): scope is Scope =>
      (SCOPES as readonly string[]).includes(scope),
    ),
    grantTypes: [...client.grantTypes],
    status: client.status,
    revokeActiveTokens: false,
  };
}

function compactUris(values: readonly string[]): string[] {
  return values.map((value) => value.trim()).filter((value) => value.length > 0);
}

function emptyToNull(value: string): string | null {
  const trimmed = value.trim();
  return trimmed.length === 0 ? null : trimmed;
}

function toggleValue<T extends string>(
  values: readonly T[],
  value: T,
  enabled: boolean,
  required: T,
): T[] {
  if (value === required) {
    return values.includes(required) ? [...values] : [required, ...values];
  }
  if (enabled) {
    return values.includes(value) ? [...values] : [...values, value];
  }
  return values.filter((item) => item !== value);
}

function buildPatch(
  original: OAuthClient,
  form: ClientFormState,
  redirectUris: string[],
  postLogoutRedirectUris: string[],
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  if (form.name !== original.name) {
    patch.name = form.name;
  }
  const description = emptyToNull(form.description);
  if (description !== original.description) {
    patch.description = description;
  }
  const logoUrl = emptyToNull(form.logoUrl);
  if (logoUrl !== original.logoUrl) {
    patch.logoUrl = logoUrl;
  }
  if (form.isFirstParty !== original.isFirstParty) {
    patch.isFirstParty = form.isFirstParty;
  }
  if (form.requireConsent !== original.requireConsent) {
    patch.requireConsent = form.requireConsent;
  }
  if (!sameList(redirectUris, original.redirectUris)) {
    patch.redirectUris = redirectUris;
  }
  if (!sameList(postLogoutRedirectUris, original.postLogoutRedirectUris)) {
    patch.postLogoutRedirectUris = postLogoutRedirectUris;
  }
  const backchannel = emptyToNull(form.backchannelLogoutUri);
  if (backchannel !== original.backchannelLogoutUri) {
    patch.backchannelLogoutUri = backchannel;
  }
  if (!sameList(form.allowedScopes, original.allowedScopes)) {
    patch.allowedScopes = form.allowedScopes;
  }
  if (!sameList(form.grantTypes, original.grantTypes)) {
    patch.grantTypes = form.grantTypes;
  }
  if (form.status !== original.status) {
    patch.status = form.status;
  }
  if (form.revokeActiveTokens) {
    patch.revokeActiveTokens = true;
  }
  return patch;
}

function sameList(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}
