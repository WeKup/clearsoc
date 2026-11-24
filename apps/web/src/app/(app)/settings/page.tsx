import type { Metadata } from "next";
import { SettingsPage } from "@/components/settings/SettingsPage";
import { getSettings } from "@/lib/api/server-data";

export const metadata: Metadata = { title: "Settings · ClearSOC" };

export default async function Page() {
  const { me, preferences, members } = await getSettings();
  return <SettingsPage me={me} preferences={preferences} members={members} />;
}
