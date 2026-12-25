import { ConsentForm } from '@/components/consent-form';

interface ConsentPageProps {
  searchParams: Promise<{ interaction?: string | string[] }>;
}

export default async function ConsentPage({ searchParams }: ConsentPageProps) {
  const params = await searchParams;
  const interaction = Array.isArray(params.interaction)
    ? params.interaction[0]
    : params.interaction;
  return <ConsentForm interactionUid={interaction} />;
}
