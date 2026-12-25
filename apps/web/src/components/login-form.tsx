'use client';

import {
  GetInteractionResponseSchema,
  GetSessionResponseSchema,
  InteractionAbortResponseSchema,
  InteractionLoginResponseSchema,
  InteractionUidSchema,
  LoginRequestSchema,
  LoginResponseSchema,
} from '@authbase/contracts';
import {
  Alert,
  AlertDescription,
  Button,
  Checkbox,
  ErrorBanner,
  FormField,
  Input,
  Label,
  Spinner,
} from '@authbase/ui';
import Link from 'next/link';
import { useEffect, useState, type SyntheticEvent } from 'react';

import { AuthShell } from '@/components/auth-shell';
import { ClientBanner } from '@/components/client-banner';
import { InterruptedLogin } from '@/components/interrupted-login';
import { PasswordField } from '@/components/password-field';
import { apiGet, apiPost, refreshCsrfToken } from '@/lib/api-client';
import { apiErrorMessage, requestIdOf } from '@/lib/form-errors';
import { initialLoginScreen, type LoginScreen } from '@/lib/login-screen';
import { INVALID_CREDENTIALS_MESSAGE } from '@/lib/messages';
import { interactionQuery, isSafeInteractionResume, safeReturnTo } from '@/lib/safe-redirect';

interface LoginFormProps {
  interactionUid?: string;
  returnTo?: string;
}

export function LoginForm({ interactionUid, returnTo }: LoginFormProps) {
  const portalHome = safeReturnTo(returnTo) ?? '/account/profile';
  const parsedUid =
    interactionUid === undefined ? undefined : InteractionUidSchema.safeParse(interactionUid);
  const uid = parsedUid?.success === true ? parsedUid.data : undefined;
  const invalidInteraction = interactionUid !== undefined && uid === undefined;

  const [screen, setScreen] = useState<LoginScreen>(() => initialLoginScreen(interactionUid));
  const [client, setClient] = useState<
    ReturnType<typeof GetInteractionResponseSchema.parse>['client'] | undefined
  >();
  const [loginHint, setLoginHint] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);
  const [formError, setFormError] = useState<string | undefined>();
  const [requestId, setRequestId] = useState<string | undefined>();
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (invalidInteraction) {
      setScreen('interrupted');
      return;
    }

    let cancelled = false;

    async function load(): Promise<void> {
      if (uid !== undefined) {
        const interaction = await apiGet(`/api/v1/interactions/${uid}`, (value) =>
          GetInteractionResponseSchema.parse(value),
        );
        if (cancelled) {
          return;
        }
        if (!interaction.ok) {
          if (interaction.status === 404 || interaction.status === 410) {
            setScreen('interrupted');
            return;
          }
          setFormError(apiErrorMessage(interaction.error, interaction.status));
          setRequestId(requestIdOf(interaction.error, interaction.status));
          setScreen('form');
          return;
        }
        if (interaction.data.prompt.name === 'consent') {
          window.location.assign(`/consent?interaction=${encodeURIComponent(uid)}`);
          return;
        }
        setClient(interaction.data.client);
        const hint = interaction.data.params.loginHint ?? '';
        setLoginHint(hint);
        setEmail(hint);
        if (interaction.data.user?.emailVerified === false) {
          setScreen('unverified');
          return;
        }
        setScreen('form');
        return;
      }

      const session = await apiGet('/api/v1/auth/session', (value) =>
        GetSessionResponseSchema.parse(value),
      );
      if (cancelled) {
        return;
      }
      if (session.ok && session.data.authenticated) {
        window.location.assign(portalHome);
        return;
      }
      setScreen('form');
    }

    void load();
    return () => {
      cancelled = true;
    };
  }, [invalidInteraction, portalHome, uid]);

  const handleSubmit = async (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(undefined);
    setRequestId(undefined);

    const parsed = LoginRequestSchema.safeParse({
      email,
      password,
      rememberMe,
    });
    if (!parsed.success) {
      setFormError('Les données soumises sont invalides.');
      return;
    }

    setIsSubmitting(true);
    try {
      if (uid !== undefined) {
        const result = await apiPost(`/api/v1/interactions/${uid}/login`, parsed.data, (value) =>
          InteractionLoginResponseSchema.parse(value),
        );
        if (!result.ok) {
          if (result.status === 404 || result.status === 410) {
            setPassword('');
            setScreen('interrupted');
            return;
          }
          if (result.error?.code === 'EMAIL_NOT_VERIFIED') {
            await refreshCsrfToken().catch(() => undefined);
            setPassword('');
            setScreen('unverified');
            return;
          }
          if (result.status === 401) {
            setFormError(INVALID_CREDENTIALS_MESSAGE);
            return;
          }
          setFormError(apiErrorMessage(result.error, result.status));
          setRequestId(requestIdOf(result.error, result.status));
          return;
        }
        await refreshCsrfToken().catch(() => undefined);
        if (result.data.status === 'redirect' && isSafeInteractionResume(result.data.redirectTo)) {
          window.location.assign(result.data.redirectTo);
          return;
        }
        setFormError('Une erreur est survenue. Réessayez.');
        return;
      }

      const result = await apiPost('/api/v1/auth/login', parsed.data, (value) =>
        LoginResponseSchema.parse(value),
      );
      if (!result.ok) {
        if (result.status === 401) {
          setFormError(INVALID_CREDENTIALS_MESSAGE);
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        setRequestId(requestIdOf(result.error, result.status));
        return;
      }
      await refreshCsrfToken().catch(() => undefined);
      window.location.assign(portalHome);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleAbort = async () => {
    if (uid === undefined) {
      return;
    }
    setIsSubmitting(true);
    try {
      const result = await apiPost(`/api/v1/interactions/${uid}/abort`, {}, (value) =>
        InteractionAbortResponseSchema.parse(value),
      );
      if (!result.ok) {
        if (result.status === 404 || result.status === 410) {
          setScreen('interrupted');
          return;
        }
        setFormError(apiErrorMessage(result.error, result.status));
        return;
      }
      if (isSafeInteractionResume(result.data.redirectTo)) {
        window.location.assign(result.data.redirectTo);
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  if (screen === 'interrupted') {
    return <InterruptedLogin />;
  }

  if (screen === 'loading') {
    return (
      <AuthShell title="Connexion">
        <Spinner label="Chargement de la demande" />
      </AuthShell>
    );
  }

  if (screen === 'unverified') {
    return (
      <AuthShell
        title="Vérifiez votre adresse email"
        banner={client ? <ClientBanner client={client} /> : null}
      >
        <UnverifiedNotice email={email || loginHint} />
      </AuthShell>
    );
  }

  const query = interactionQuery(uid);

  return (
    <AuthShell
      title="Connexion"
      description="Utilisez votre compte AuthBase."
      banner={client ? <ClientBanner client={client} /> : null}
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => void handleSubmit(event)}
        noValidate
      >
        {formError ? (
          formError === INVALID_CREDENTIALS_MESSAGE ? (
            <Alert variant="destructive">
              <AlertDescription>{formError}</AlertDescription>
            </Alert>
          ) : (
            <ErrorBanner requestId={requestId}>{formError}</ErrorBanner>
          )
        ) : null}
        <FormField id="login-email" label="Email" required>
          <Input
            id="login-email"
            name="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
          />
        </FormField>
        <PasswordField
          id="login-password"
          label="Mot de passe"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={setPassword}
        />
        <div className="flex items-center gap-2">
          <Checkbox
            id="remember-me"
            checked={rememberMe}
            onCheckedChange={(value) => {
              setRememberMe(value === true);
            }}
          />
          <Label htmlFor="remember-me">Rester connecté</Label>
        </div>
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? 'Connexion…' : 'Se connecter'}
        </Button>
        {uid !== undefined ? (
          <Button
            type="button"
            variant="outline"
            disabled={isSubmitting}
            onClick={() => void handleAbort()}
          >
            Annuler
          </Button>
        ) : null}
        <p className="text-sm">
          <Link className="underline underline-offset-4" href={`/forgot-password${query}`}>
            Mot de passe oublié
          </Link>
        </p>
        <p className="text-sm">
          <Link className="underline underline-offset-4" href={`/register${query}`}>
            Créer un compte
          </Link>
        </p>
      </form>
    </AuthShell>
  );
}

function UnverifiedNotice({ email }: { email: string }) {
  const [message, setMessage] = useState<string | undefined>();
  const [isSending, setIsSending] = useState(false);

  const handleResend = async () => {
    setIsSending(true);
    try {
      const body = email.length > 0 ? { email } : {};
      const result = await apiPost('/api/v1/auth/resend-verification', body, () => undefined);
      if (!result.ok) {
        setMessage(apiErrorMessage(result.error, result.status));
        return;
      }
      setMessage('Si un compte non vérifié correspond à cette adresse, un email a été envoyé.');
    } finally {
      setIsSending(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm leading-relaxed">
        Votre adresse email n’est pas encore vérifiée. Consultez votre boîte de réception, puis
        reconnectez-vous pour continuer.
      </p>
      <Button type="button" onClick={() => void handleResend()} disabled={isSending}>
        Renvoyer l’email de vérification
      </Button>
      {message ? (
        <Alert>
          <AlertDescription>{message}</AlertDescription>
        </Alert>
      ) : null}
    </div>
  );
}
