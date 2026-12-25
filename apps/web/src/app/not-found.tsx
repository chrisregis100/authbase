import { AuthShell } from '@/components/auth-shell';

export default function NotFoundPage() {
  return (
    <AuthShell title="Page introuvable">
      <p className="text-sm">Cette page n’existe pas.</p>
    </AuthShell>
  );
}
