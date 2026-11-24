"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { api } from "@/lib/api/browser";
import { authErrorMessage } from "@/lib/auth-messages";
import { AuthCard } from "./AuthCard";
import { FormError } from "./FormError";

/** `next` est déjà validé par la page (`safeNextPath`). */
export function LoginForm({ next }: { next: string }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    setPending(true);
    setError(null);
    try {
      await api.post("/auth/login", {
        email: String(form.get("email") ?? ""),
        password: String(form.get("password") ?? ""),
      });
      // Navigation complète : les écrans serveur relisent les cookies tout neufs.
      window.location.assign(next);
    } catch (err) {
      setError(authErrorMessage("login", err));
      setPending(false);
    }
  }

  const registerHref = next === "/" ? "/register" : `/register?next=${encodeURIComponent(next)}`;

  return (
    <AuthCard
      title="Connexion"
      footer={
        <>
          Pas encore de compte ? <Link href={registerHref}>Créer un compte</Link>
        </>
      }
    >
      <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4" aria-describedby="login-error">
        <Input
          name="email"
          type="email"
          label="E-mail"
          autoComplete="username"
          inputMode="email"
          required
          maxLength={320}
          autoFocus
        />
        <Input
          name="password"
          type="password"
          label="Mot de passe"
          autoComplete="current-password"
          required
          maxLength={1024}
        />
        <FormError id="login-error" message={error} />
        <Button type="submit" loading={pending} className="w-full">
          {pending ? "Connexion…" : "Se connecter"}
        </Button>
      </form>
    </AuthCard>
  );
}
