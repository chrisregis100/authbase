'use client';

import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@authbase/ui';
import { useState } from 'react';

interface SecretOnceDialogProps {
  open: boolean;
  clientId: string;
  clientSecret: string;
  onClose: () => void;
}

export function SecretOnceDialog({ open, clientId, clientSecret, onClose }: SecretOnceDialogProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(clientSecret);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  const handleOpenChange = (nextOpen: boolean) => {
    if (!nextOpen) {
      setCopied(false);
      onClose();
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent
        showCloseButton={false}
        onEscapeKeyDown={(event) => {
          event.preventDefault();
        }}
        onPointerDownOutside={(event) => {
          event.preventDefault();
        }}
        onInteractOutside={(event) => {
          event.preventDefault();
        }}
      >
        <DialogHeader>
          <DialogTitle>Secret client</DialogTitle>
          <DialogDescription>
            Ce secret ne sera plus jamais affiché après fermeture. Copiez-le maintenant et
            conservez-le dans un coffre.
          </DialogDescription>
        </DialogHeader>
        <dl className="flex flex-col gap-3">
          <div>
            <dt className="text-sm text-muted-foreground">client_id</dt>
            <dd className="break-all font-mono text-sm">{clientId}</dd>
          </div>
          <div>
            <dt className="text-sm text-muted-foreground">client_secret</dt>
            <dd className="break-all font-mono text-sm">{clientSecret}</dd>
          </div>
        </dl>
        <p className="sr-only" aria-live="polite">
          {copied ? 'Secret copié dans le presse-papiers.' : ''}
        </p>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => void handleCopy()}>
            {copied ? 'Copié' : 'Copier'}
          </Button>
          <Button type="button" onClick={onClose}>
            J’ai copié le secret
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
