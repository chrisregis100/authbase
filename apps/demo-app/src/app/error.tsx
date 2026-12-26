'use client';

import { Button, Card, Typography } from '@heroui/react';

export default function ErrorPage({
  error: _error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <Card className="mx-auto w-full max-w-xl">
      <Card.Header className="gap-3">
        <Typography type="h1">Une erreur est survenue</Typography>
        <Card.Description>
          L’application de démo n’a pas pu afficher cette page. Réessayez, ou reconnectez-vous avec
          AuthBase.
        </Card.Description>
      </Card.Header>
      <Card.Footer className="flex flex-col gap-3 sm:flex-row">
        <Button onPress={reset}>Réessayer</Button>
        <a className="button button--outline inline-flex items-center justify-center" href="/">
          Retour à l’accueil
        </a>
      </Card.Footer>
    </Card>
  );
}
