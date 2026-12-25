'use client';

import {
  ListClientsResponseSchema,
  type ClientStatus,
  type OAuthClient,
} from '@authbase/contracts';
import {
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  FormField,
  Input,
  Spinner,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@authbase/ui';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';

import { NativeSelect } from '@/components/native-select';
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
        <Button asChild>
          <Link href="/admin/clients/new">Nouveau client</Link>
        </Button>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <FormField id="client-search" label="Recherche">
          <Input
            id="client-search"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
            }}
          />
        </FormField>
        <FormField id="client-status" label="Statut">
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
        </FormField>
      </div>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {isLoading ? (
        <Spinner label="Chargement des clients" />
      ) : items.length === 0 ? (
        <EmptyState title="Aucun client" description="Créez un client OAuth pour commencer." />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Nom</TableHead>
              <TableHead>Identifiant</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Statut</TableHead>
              <TableHead>Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((client) => (
              <TableRow key={client.id}>
                <TableCell>
                  <div className="flex flex-wrap items-center gap-2">
                    <span>{client.name}</span>
                    {client.isFirstParty ? <Badge variant="secondary">First-party</Badge> : null}
                  </div>
                </TableCell>
                <TableCell className="font-mono text-xs">{client.clientId}</TableCell>
                <TableCell>
                  <Badge variant="outline">{client.clientType}</Badge>
                </TableCell>
                <TableCell>
                  <Badge variant={client.status === 'active' ? 'success' : 'warning'}>
                    {client.status === 'active' ? 'Actif' : 'Désactivé'}
                  </Badge>
                </TableCell>
                <TableCell>
                  <Button asChild variant="outline" size="sm">
                    <Link href={`/admin/clients/${client.id}`}>Modifier</Link>
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {hasMore && !isLoading ? (
        <Button
          type="button"
          variant="outline"
          disabled={isLoadingMore}
          onClick={() => {
            void handleLoadMore();
          }}
        >
          {isLoadingMore ? 'Chargement…' : 'Charger plus'}
        </Button>
      ) : null}
    </div>
  );
}
