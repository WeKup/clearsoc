import { AuthLayout } from "@/components/auth/AuthLayout";

/** Connexion, inscription, reprise de session : sans sidebar. */
export default function AuthGroupLayout({ children }: { children: React.ReactNode }) {
  return <AuthLayout>{children}</AuthLayout>;
}
