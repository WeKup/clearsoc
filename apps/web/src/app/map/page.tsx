import type { Metadata } from "next";
import { AttackMap } from "@/components/map/AttackMap";

export const metadata: Metadata = { title: "Carte des attaques · ClearSOC" };

export default function Page() {
  return <AttackMap />;
}
