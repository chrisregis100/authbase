'use client';

import {
  AUDIT_EVENT_TYPES,
  AUDIT_OUTCOMES,
  ListAuditLogsResponseSchema,
  type AuditLogEntry,
  type AuditOutcome,
} from '@authbase/contracts';
import { Button, Card, Table } from '@heroui/react';
import { useEffect, useRef, useState } from 'react';

import { EmptyPanel } from '@/components/empty-panel';
import { FormField } from '@/components/form-field';
import { LoadingState } from '@/components/loading-state';
import { NativeField, NativeSelect } from '@/components/native-select';
import { ErrorBanner } from '@/components/status-alert';
import { apiGet } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { withQuery } from '@/lib/query';

export function AuditLogsPanel() {
  const [items, setItems] = useState<AuditLogEntry[]>([]);
  const [eventType, setEventType] = useState('');
  const [outcome, setOutcome] = useState<'' | AuditOutcome>('');
  const [clientId, setClientId] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [cursor, setCursor] = useState<string | undefined>();
  const [hasMore, setHasMore] = useState(false);
  const [selected, setSelected] = useState<AuditLogEntry | undefined>();
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const requestSeq = useRef(0);
  const detailRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (selected !== undefined) {
      detailRef.current?.scrollIntoView({ block: 'nearest' });
    }
  }, [selected]);

  useEffect(() => {
    const seq = ++requestSeq.current;
    async function start(): Promise<void> {
      setIsLoading(true);
      setIsLoadingMore(false);
      setFormError(undefined);
      setHasMore(false);
      const result = await apiGet(
        withQuery('/api/v1/admin/audit-logs', {
          eventType: eventType || undefined,
          outcome: outcome || undefined,
          clientId: clientId.trim() || undefined,
          from: toIsoFilter(from),
          to: toIsoFilter(to),
        }),
        (value) => ListAuditLogsResponseSchema.parse(value),
      );
      if (seq !== requestSeq.current) {
        return;
      }
      if (!result.ok) {
        if (result.status === 401) {
          window.location.assign('/login?returnTo=/admin/audit-logs');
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
  }, [clientId, eventType, from, outcome, to]);

  const handleLoadMore = async () => {
    if (isLoading || isLoadingMore || cursor === undefined) {
      return;
    }
    const seq = requestSeq.current;
    setIsLoadingMore(true);
    try {
      const result = await apiGet(
        withQuery('/api/v1/admin/audit-logs', {
          eventType: eventType || undefined,
          outcome: outcome || undefined,
          clientId: clientId.trim() || undefined,
          from: toIsoFilter(from),
          to: toIsoFilter(to),
          cursor,
        }),
        (value) => ListAuditLogsResponseSchema.parse(value),
      );
      if (seq !== requestSeq.current) {
        return;
      }
      if (!result.ok) {
        if (result.status === 401) {
          window.location.assign('/login?returnTo=/admin/audit-logs');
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
      <h2 className="text-lg font-semibold">Journal d’audit</h2>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <NativeField id="audit-event" label="Type d’événement">
          <NativeSelect
            id="audit-event"
            value={eventType}
            onChange={(event) => {
              setEventType(event.target.value);
            }}
          >
            <option value="">Tous</option>
            {AUDIT_EVENT_TYPES.map((type) => (
              <option key={type} value={type}>
                {type}
              </option>
            ))}
          </NativeSelect>
        </NativeField>
        <NativeField id="audit-outcome" label="Résultat">
          <NativeSelect
            id="audit-outcome"
            value={outcome}
            onChange={(event) => {
              const value = event.target.value;
              setOutcome(isOutcome(value) ? value : '');
            }}
          >
            <option value="">Tous</option>
            {AUDIT_OUTCOMES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </NativeSelect>
        </NativeField>
        <FormField id="audit-client" label="Client ID" value={clientId} onChange={setClientId} />
        <FormField
          id="audit-from"
          label="Depuis"
          type="datetime-local"
          value={from}
          onChange={setFrom}
        />
        <FormField
          id="audit-to"
          label="Jusqu’à"
          type="datetime-local"
          value={to}
          onChange={setTo}
        />
      </div>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {isLoading ? (
        <LoadingState label="Chargement du journal" />
      ) : items.length === 0 ? (
        <EmptyPanel
          title="Aucun événement"
          description="Aucun journal ne correspond aux filtres."
        />
      ) : (
        <>
          <p className="text-xs text-muted md:hidden">Faites défiler le tableau horizontalement.</p>
          <Table>
            <Table.ScrollContainer>
              <Table.Content aria-label="Journal d’audit">
                <Table.Header>
                  <Table.Column isRowHeader>Date</Table.Column>
                  <Table.Column>Événement</Table.Column>
                  <Table.Column>Résultat</Table.Column>
                  <Table.Column>Client</Table.Column>
                  <Table.Column>Détail</Table.Column>
                </Table.Header>
                <Table.Body>
                  {items.map((entry) => (
                    <Table.Row key={entry.id} id={entry.id}>
                      <Table.Cell>{formatDate(entry.createdAt)}</Table.Cell>
                      <Table.Cell className="font-mono text-xs">{entry.eventType}</Table.Cell>
                      <Table.Cell>{entry.outcome}</Table.Cell>
                      <Table.Cell className="font-mono text-xs">{entry.clientId ?? '—'}</Table.Cell>
                      <Table.Cell>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onPress={() => {
                            setSelected(entry);
                          }}
                        >
                          Voir
                        </Button>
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
      {selected ? (
        <Card>
          <aside ref={detailRef}>
            <Card.Header className="flex flex-row items-center justify-between gap-2">
              <h3 className="font-semibold">Détail de l’événement</h3>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onPress={() => {
                  setSelected(undefined);
                }}
              >
                Fermer
              </Button>
            </Card.Header>
            <Card.Content>
              <p className="text-sm text-muted">requestId : {selected.requestId}</p>
              <pre className="mt-3 overflow-x-auto rounded-xl bg-default p-3 text-xs">
                {JSON.stringify(selected.metadata, null, 2)}
              </pre>
            </Card.Content>
          </aside>
        </Card>
      ) : null}
    </div>
  );
}

function isOutcome(value: string): value is AuditOutcome {
  return (AUDIT_OUTCOMES as readonly string[]).includes(value);
}

function toIsoFilter(value: string): string | undefined {
  if (value.length === 0) {
    return undefined;
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return undefined;
  }
  return date.toISOString();
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString('fr-FR');
}
