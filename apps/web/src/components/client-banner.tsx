'use client';

import type { GetInteractionResponse } from '@authbase/contracts';
import { Avatar, Card, Chip } from '@heroui/react';

import { clientInitials } from '@/lib/client-initials';

interface ClientBannerProps {
  client: GetInteractionResponse['client'];
}

export function ClientBanner({ client }: ClientBannerProps) {
  const initials = clientInitials(client.name);

  return (
    <Card
      className="w-full"
      variant="secondary"
      aria-label={`Connexion demandée par ${client.name}`}
    >
      <Card.Content className="flex items-center gap-3 py-3">
        <Avatar>
          {client.logoUrl ? <Avatar.Image src={client.logoUrl} alt="" /> : null}
          <Avatar.Fallback>{initials}</Avatar.Fallback>
        </Avatar>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="truncate font-medium">{client.name}</p>
            {client.isFirstParty ? (
              <Chip size="sm" variant="soft" color="accent">
                Officielle
              </Chip>
            ) : null}
          </div>
          <p className="truncate text-sm text-muted">{client.domain}</p>
        </div>
      </Card.Content>
    </Card>
  );
}
