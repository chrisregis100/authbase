'use client';

import {
  ListClientsResponseSchema,
  type ClientStatus,
  type OAuthClient,
} from '@authbase/contracts';
import { Button, Chip, Table } from '@heroui/react';
import { useEffect, useRef, useState } from 'react';

import { ButtonLink } from '@/components/button-link';
import { EmptyPanel } from '@/components/empty-panel';
import { FormField } from '@/components/form-field';
import { LoadingState } from '@/components/loading-state';
import { NativeField, NativeSelect } from '@/components/native-select';
import { ErrorBanner } from '@/components/status-alert';
import { apiGet } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { withQuery } from '@/lib/query';

export function ClientsTable() {
  const [items, setItems] = useState<OAuthClient[]>([]);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState<'' | ClientStatus>('');
  const [cursor, setCursor] = useState<string | undefined>();
  const [hasMore, setHasMore] = useState(false);
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const requestSeq = useRef(0);

  useEffect(() => {
    const seq = ++requestSeq.current;
    async function start(): Promise<void> {
      setIsLoading(true);
      setIsLoadingMore(false);
      setFormError(undefined);
      setHasMore(false);
      const result = await apiGet(
        withQuery('/api/v1/admin/clients', {
          search: search.trim() || undefined,
          status: status || undefined,
        }),
        (value) => ListClientsResponseSchema.parse(value),
      );
      if (seq !== requestSeq.current) {
        return;
      }
      if (!result.ok) {
        if (result.status === 401) {
          window.location.assign('/login?returnTo=/admin/clients');
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        setIsLoading(false);
        return;
      }
      setItems(result.data.items);
      setCursor(result.data.pageInfo.nextCursor ?? undefined);
      setHasMore(result.data.pageInfo.hasMore);
      setIsLoading(false);
    }
    void start();
  }, [search, status]);

  const handleLoadMore = async () => {
    if (isLoading || isLoadingMore || cursor === undefined) {
      return;
    }
    const seq = requestSeq.current;
    setIsLoadingMore(true);
    try {
      const result = await apiGet(
        withQuery('/api/v1/admin/clients', {
          search: search.trim() || undefined,
          status: status || undefined,
          cursor,
        }),
        (value) => ListClientsResponseSchema.parse(value),
      );
      if (seq !== requestSeq.current) {
        return;
      }
      if (!result.ok) {
        if (result.status === 401) {
          window.location.assign('/login?returnTo=/admin/clients');
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      setItems((current) => [...current, ...result.data.items]);
      setCursor(result.data.pageInfo.nextCursor ?? undefined);
      setHasMore(result.data.pageInfo.hasMore);
    } finally {
      if (seq === requestSeq.current) {
        setIsLoadingMore(false);
      }
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">Clients OAuth</h2>
        <ButtonLink href="/admin/clients/new">Nouveau client</ButtonLink>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <FormField id="client-search" label="Recherche" value={search} onChange={setSearch} />
        <NativeField id="client-status" label="Statut">
          <NativeSelect
            id="client-status"
            value={status}
            onChange={(event) => {
              const value = event.target.value;
              setStatus(value === 'active' || value === 'disabled' ? value : '');
            }}
          >
            <option value="">Tous</option>
            <option value="active">Actif</option>
            <option value="disabled">Désactivé</option>
          </NativeSelect>
        </NativeField>
      </div>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {isLoading ? (
        <LoadingState label="Chargement des clients" />
      ) : items.length === 0 ? (
        <EmptyPanel title="Aucun client" description="Créez un client OAuth pour commencer." />
      ) : (
        <>
          <p className="text-xs text-muted md:hidden">Faites défiler le tableau horizontalement.</p>
          <Table>
            <Table.ScrollContainer>
              <Table.Content aria-label="Clients OAuth">
                <Table.Header>
                  <Table.Column isRowHeader>Nom</Table.Column>
                  <Table.Column>Identifiant</Table.Column>
                  <Table.Column>Type</Table.Column>
                  <Table.Column>Statut</Table.Column>
                  <Table.Column>Actions</Table.Column>
                </Table.Header>
                <Table.Body>
                  {items.map((client) => (
                    <Table.Row key={client.id} id={client.id}>
                      <Table.Cell>
                        <div className="flex flex-wrap items-center gap-2">
                          <span>{client.name}</span>
                          {client.isFirstParty ? (
                            <Chip size="sm" variant="soft">
                              First-party
                            </Chip>
                          ) : null}
                        </div>
                      </Table.Cell>
                      <Table.Cell className="font-mono text-xs">{client.clientId}</Table.Cell>
                      <Table.Cell>
                        <Chip size="sm" variant="secondary">
                          {client.clientType}
                        </Chip>
                      </Table.Cell>
                      <Table.Cell>
                        <Chip
                          size="sm"
                          variant="soft"
                          color={client.status === 'active' ? 'success' : 'warning'}
                        >
                          {client.status === 'active' ? 'Actif' : 'Désactivé'}
                        </Chip>
                      </Table.Cell>
                      <Table.Cell>
                        <ButtonLink
                          href={`/admin/clients/${client.id}`}
                          variant="outline"
                          size="sm"
                        >
                          Modifier
                        </ButtonLink>
                      </Table.Cell>
                    </Table.Row>
                  ))}
                </Table.Body>
              </Table.Content>
            </Table.ScrollContainer>
          </Table>
        </>
      )}
      {hasMore && !isLoading ? (
        <Button
          type="button"
          variant="outline"
          isDisabled={isLoadingMore}
          onPress={() => {
            void handleLoadMore();
          }}
        >
          {isLoadingMore ? 'Chargement…' : 'Charger plus'}
        </Button>
      ) : null}
    </div>
  );
}
