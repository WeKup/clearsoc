"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { api } from "@/lib/api/browser";
import { authErrorMessage } from "@/lib/auth-messages";
import { AuthCard } from "./AuthCard";
import { FormError } from "./FormError";

const MIN_PASSWORD = 12;
const MAX_PASSWORD = 128;

/**
 * Inscription. L'API répond 202 que l'e-mail soit libre ou déjà pris, sans connecter :
 * le front enchaîne la connexion. Si elle échoue, le message ne dit pas pourquoi.
 */
export function RegisterForm({ next }: { next: string }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | undefined>();

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    const name = String(form.get("name") ?? "").trim();
    const email = String(form.get("email") ?? "").trim();
    const password = String(form.get("password") ?? "");

    // Longueur comptée en caractères, comme l'API (pas en unités UTF-16).
    const length = [...password].length;
    if (length < MIN_PASSWORD || length > MAX_PASSWORD) {
      setPasswordError(`De ${MIN_PASSWORD} à ${MAX_PASSWORD} caractères.`);
      return;
    }
    setPasswordError(undefined);
    setPending(true);
    setError(null);

    try {
      await api.post("/auth/register", { name, email, password });
    } catch (err) {
      setError(authErrorMessage("register", err));
      setPending(false);
      return;
    }
    try {
      await api.post("/auth/login", { email, password });
      window.location.assign(next);
    } catch (err) {
      setError(authErrorMessage("register-login", err));
      setPending(false);
    }
  }

  const loginHref = next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`;

  return (
    <AuthCard
      title="Créer un compte"
      description="Une organisation est créée pour vous ; vous pourrez y brancher vos sources."
      footer={
        <>
          Déjà un compte ? <Link href={loginHref}>Se connecter</Link>
        </>
      }
    >
      <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4" aria-describedby="register-error">
        <Input name="name" label="Nom" autoComplete="name" required maxLength={120} autoFocus />
        <Input
          name="email"
          type="email"
          label="E-mail"
          autoComplete="email"
          inputMode="email"
          required
          maxLength={320}
        />
        <Input
          name="password"
          type="password"
          label="Mot de passe"
          autoComplete="new-password"
          required
          hint={`De ${MIN_PASSWORD} à ${MAX_PASSWORD} caractères.`}
          error={passwordError}
        />
        <FormError id="register-error" message={error} />
        <Button type="submit" loading={pending} className="w-full">
          {pending ? "Création…" : "Créer le compte"}
        </Button>
      </form>
    </AuthCard>
  );
}
