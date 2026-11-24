import { AppLayout } from "@/components/layout/AppLayout";
import { UserProvider } from "@/components/layout/UserContext";
import { getMe } from "@/lib/api/server-data";
import { RealtimeProvider } from "@/lib/realtime/live";

/** Écrans de l'application : sidebar, header et palette de commandes. */
export default async function AppGroupLayout({ children }: { children: React.ReactNode }) {
  const me = await getMe();
  return (
    <UserProvider user={{ name: me.name, email: me.email }}>
      <RealtimeProvider>
        <AppLayout>{children}</AppLayout>
      </RealtimeProvider>
    </UserProvider>
  );
}
