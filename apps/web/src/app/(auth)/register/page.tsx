import { RegisterForm } from '@/components/register-form';

interface RegisterPageProps {
  searchParams: Promise<{ interaction?: string | string[] }>;
}

export default async function RegisterPage({ searchParams }: RegisterPageProps) {
  const params = await searchParams;
  const interaction = Array.isArray(params.interaction)
    ? params.interaction[0]
    : params.interaction;
  return <RegisterForm interactionUid={interaction} />;
}
