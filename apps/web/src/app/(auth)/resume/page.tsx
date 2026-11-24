import type { Metadata } from "next";
import { ResumeSession } from "@/components/auth/ResumeSession";
import { safeNextPath } from "@/lib/navigation";

export const metadata: Metadata = { title: "ClearSOC" };

interface AuthPageProps {
  searchParams: Promise<{ next?: string | string[] }>;
}

export default async function ResumePage({ searchParams }: AuthPageProps) {
  const { next } = await searchParams;
  return <ResumeSession next={safeNextPath(typeof next === "string" ? next : null)} />;
}
