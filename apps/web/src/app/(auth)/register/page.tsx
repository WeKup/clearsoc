import type { Metadata } from "next";
import { RegisterForm } from "@/components/auth/RegisterForm";
import { safeNextPath } from "@/lib/navigation";

export const metadata: Metadata = { title: "Créer un compte · ClearSOC" };

interface AuthPageProps {
  searchParams: Promise<{ next?: string | string[] }>;
}

export default async function RegisterPage({ searchParams }: AuthPageProps) {
  const { next } = await searchParams;
  return <RegisterForm next={safeNextPath(typeof next === "string" ? next : null)} />;
}
