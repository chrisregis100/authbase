'use client';

import type { GetInteractionResponse } from '@authbase/contracts';
import { Badge } from '@authbase/ui';

interface ClientBannerProps {
  client: GetInteractionResponse['client'];
}

export function ClientBanner({ client }: ClientBannerProps) {
  const initials = clientInitials(client.name);

  return (
    <aside
      className="flex items-center gap-3 rounded-xl border border-border bg-card px-4 py-3 shadow-sm"
      aria-label={`Connexion demandée par ${client.name}`}
    >
      {client.logoUrl ? (
        <img
          src={client.logoUrl}
          alt=""
          width={40}
          height={40}
          className="size-10 rounded-md object-contain"
        />
      ) : (
        <span
          aria-hidden="true"
          className="flex size-10 items-center justify-center rounded-md bg-secondary text-sm font-semibold"
        >
          {initials}
        </span>
      )}
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <p className="truncate font-medium">{client.name}</p>
          {client.isFirstParty ? <Badge variant="secondary">Officielle</Badge> : null}
        </div>
        <p className="truncate text-sm text-muted-foreground">{client.domain}</p>
      </div>
    </aside>
  );
}

function clientInitials(name: string): string {
  const parts = name
    .trim()
    .split(/\s+/)
    .filter((part) => part.length > 0);
  const first = parts[0]?.[0] ?? 'A';
  const second = parts.length > 1 ? (parts[1]?.[0] ?? '') : (parts[0]?.[1] ?? '');
  return `${first}${second}`.toUpperCase();
}
