import { AppLayout } from "@/components/layout/AppLayout";
import { UserProvider } from "@/components/layout/UserContext";
import { getMe } from "@/lib/api/server-data";

/** Écrans de l'application : sidebar, header et palette de commandes. */
export default async function AppGroupLayout({ children }: { children: React.ReactNode }) {
  const me = await getMe();
  return (
    <UserProvider user={{ name: me.name, email: me.email }}>
      <AppLayout>{children}</AppLayout>
    </UserProvider>
  );
}
