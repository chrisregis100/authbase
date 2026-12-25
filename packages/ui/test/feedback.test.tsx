import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { Badge } from '../src/components/badge.js';
import { EmptyState, List, ListItem } from '../src/components/list.js';
import { Skeleton } from '../src/components/skeleton.js';
import { Spinner } from '../src/components/spinner.js';
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '../src/components/table.js';

describe('status and collection helpers', () => {
  it('renders a badge and an empty list state', () => {
    render(
      <>
        <Badge>Officielle</Badge>
        <EmptyState title="Aucune session" description="Connectez-vous depuis un appareil." />
        <List>
          <ListItem>Session actuelle</ListItem>
        </List>
      </>,
    );

    expect(screen.getByText('Officielle')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Aucune session' })).toBeInTheDocument();
    expect(screen.getByText('Session actuelle')).toBeInTheDocument();
  });

  it('announces loading with skeleton and spinner', () => {
    render(
      <>
        <Skeleton className="h-8 w-32" />
        <Spinner />
      </>,
    );

    expect(screen.getAllByRole('status')).toHaveLength(2);
    expect(screen.getAllByText('Chargement')).toHaveLength(2);
  });

  it('renders an accessible table caption', () => {
    render(
      <Table>
        <TableCaption>Clients OAuth</TableCaption>
        <TableHeader>
          <TableRow>
            <TableHead>Nom</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow>
            <TableCell>demo-app-1</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );

    expect(screen.getByRole('table', { name: 'Clients OAuth' })).toBeInTheDocument();
  });
});
