'use client';

import { Button, Modal } from '@heroui/react';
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
    <Modal>
      <Modal.Backdrop
        isOpen={open}
        isDismissable={false}
        isKeyboardDismissDisabled
        onOpenChange={handleOpenChange}
      >
        <Modal.Container>
          <Modal.Dialog>
            <Modal.Header>
              <Modal.Heading>Secret client</Modal.Heading>
            </Modal.Header>
            <Modal.Body>
              <p className="text-sm text-muted">
                Ce secret ne sera plus jamais affiché après fermeture. Copiez-le maintenant et
                conservez-le dans un coffre.
              </p>
              <dl className="mt-4 flex flex-col gap-3">
                <div>
                  <dt className="text-sm text-muted">client_id</dt>
                  <dd className="break-all font-mono text-sm">{clientId}</dd>
                </div>
                <div>
                  <dt className="text-sm text-muted">client_secret</dt>
                  <dd className="break-all font-mono text-sm">{clientSecret}</dd>
                </div>
              </dl>
              <p className="sr-only" aria-live="polite">
                {copied ? 'Secret copié dans le presse-papiers.' : ''}
              </p>
            </Modal.Body>
            <Modal.Footer>
              <Button type="button" variant="outline" onPress={() => void handleCopy()}>
                {copied ? 'Copié' : 'Copier'}
              </Button>
              <Button type="button" onPress={onClose}>
                J’ai copié le secret
              </Button>
            </Modal.Footer>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
    </Modal>
  );
}
