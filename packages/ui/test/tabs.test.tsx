import { render, screen } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { Tabs, TabsContent, TabsList, TabsTrigger } from '../src/components/tabs.js';

describe('Tabs', () => {
  it('moves between panels with the keyboard', async () => {
    const user = userEvent.setup();

    render(
      <Tabs defaultValue="profile">
        <TabsList aria-label="Compte">
          <TabsTrigger value="profile">Profil</TabsTrigger>
          <TabsTrigger value="sessions">Sessions</TabsTrigger>
        </TabsList>
        <TabsContent value="profile">Profil utilisateur</TabsContent>
        <TabsContent value="sessions">Sessions actives</TabsContent>
      </Tabs>,
    );

    expect(screen.getByRole('tab', { name: 'Profil' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Profil utilisateur')).toBeVisible();

    await user.click(screen.getByRole('tab', { name: 'Profil' }));
    await user.keyboard('{ArrowRight}');

    expect(screen.getByRole('tab', { name: 'Sessions' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Sessions actives')).toBeVisible();
  });
});
