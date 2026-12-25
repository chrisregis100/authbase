'use client';

import {
  AUDIT_EVENT_TYPES,
  AUDIT_OUTCOMES,
  ListAuditLogsResponseSchema,
  type AuditLogEntry,
  type AuditOutcome,
} from '@authbase/contracts';
import {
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
import { useEffect, useRef, useState } from 'react';

import { NativeSelect } from '@/components/native-select';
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
        <FormField id="audit-event" label="Type d’événement">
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
        </FormField>
        <FormField id="audit-outcome" label="Résultat">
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
        </FormField>
        <FormField id="audit-client" label="Client ID">
          <Input
            id="audit-client"
            value={clientId}
            onChange={(event) => {
              setClientId(event.target.value);
            }}
          />
        </FormField>
        <FormField id="audit-from" label="Depuis">
          <Input
            id="audit-from"
            type="datetime-local"
            value={from}
            onChange={(event) => {
              setFrom(event.target.value);
            }}
          />
        </FormField>
        <FormField id="audit-to" label="Jusqu’à">
          <Input
            id="audit-to"
            type="datetime-local"
            value={to}
            onChange={(event) => {
              setTo(event.target.value);
            }}
          />
        </FormField>
      </div>
      {formError ? <ErrorBanner requestId={requestId}>{formError}</ErrorBanner> : null}
      {isLoading ? (
        <Spinner label="Chargement du journal" />
      ) : items.length === 0 ? (
        <EmptyState
          title="Aucun événement"
          description="Aucun journal ne correspond aux filtres."
        />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Date</TableHead>
              <TableHead>Événement</TableHead>
              <TableHead>Résultat</TableHead>
              <TableHead>Client</TableHead>
              <TableHead>Détail</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((entry) => (
              <TableRow key={entry.id}>
                <TableCell>{formatDate(entry.createdAt)}</TableCell>
                <TableCell className="font-mono text-xs">{entry.eventType}</TableCell>
                <TableCell>{entry.outcome}</TableCell>
                <TableCell className="font-mono text-xs">{entry.clientId ?? '—'}</TableCell>
                <TableCell>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setSelected(entry);
                    }}
                  >
                    Voir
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
      {selected ? (
        <aside ref={detailRef} className="rounded-lg border border-border p-4">
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="font-semibold">Détail de l’événement</h3>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setSelected(undefined);
              }}
            >
              Fermer
            </Button>
          </div>
          <p className="text-sm text-muted-foreground">requestId : {selected.requestId}</p>
          <pre className="mt-3 overflow-x-auto rounded-md bg-muted p-3 text-xs">
            {JSON.stringify(selected.metadata, null, 2)}
          </pre>
        </aside>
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
