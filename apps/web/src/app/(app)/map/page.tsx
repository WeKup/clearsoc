import type { Metadata } from "next";
import { AttackMap } from "@/components/map/AttackMap";
import { getAttacks } from "@/lib/api/server-data";

export const metadata: Metadata = { title: "Carte des attaques · ClearSOC" };

export default async function Page() {
  const { attacks, now } = await getAttacks();
  return <AttackMap attacks={attacks} now={now} />;
}
