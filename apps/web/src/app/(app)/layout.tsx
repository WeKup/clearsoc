import { AppLayout } from "@/components/layout/AppLayout";

/** Écrans de l'application : sidebar, header et palette de commandes. */
export default function AppGroupLayout({ children }: { children: React.ReactNode }) {
  return <AppLayout>{children}</AppLayout>;
}
