import { ForgotPasswordForm } from '@/components/forgot-password-form';

interface ForgotPasswordPageProps {
  searchParams: Promise<{ interaction?: string | string[] }>;
}

export default async function ForgotPasswordPage({ searchParams }: ForgotPasswordPageProps) {
  const params = await searchParams;
  const interaction = Array.isArray(params.interaction)
    ? params.interaction[0]
    : params.interaction;
  return <ForgotPasswordForm interactionUid={interaction} />;
}
