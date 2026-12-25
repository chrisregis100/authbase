import { ClientEditor } from '@/components/client-editor';

interface AdminClientPageProps {
  params: Promise<{ id: string }>;
}

export default async function AdminClientPage({ params }: AdminClientPageProps) {
  const { id } = await params;
  return <ClientEditor clientPk={id} />;
}
