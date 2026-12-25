import { LoginForm } from '@/components/login-form';

interface LoginPageProps {
  searchParams: Promise<{ interaction?: string | string[] }>;
}

export default async function LoginPage({ searchParams }: LoginPageProps) {
  const params = await searchParams;
  const interaction = firstParam(params.interaction);
  return <LoginForm interactionUid={interaction} />;
}

function firstParam(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}
