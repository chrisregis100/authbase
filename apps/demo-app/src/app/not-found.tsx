import { Card, Typography } from '@heroui/react';

import { ActionLink } from '@/components/action-link';

export default function NotFoundPage() {
  return (
    <Card className="mx-auto w-full max-w-xl">
      <Card.Header className="gap-3">
        <Typography type="h1">Page introuvable</Typography>
        <Card.Description>Cette page n’existe pas sur cette application de démo.</Card.Description>
      </Card.Header>
      <Card.Footer>
        <ActionLink href="/">Retour à l’accueil</ActionLink>
      </Card.Footer>
    </Card>
  );
}
