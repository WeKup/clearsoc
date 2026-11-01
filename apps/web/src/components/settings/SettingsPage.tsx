"use client";

import { useId, useState } from "react";
import Link from "next/link";
import { ArrowRight, UserPlus, Users } from "lucide-react";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { Switch } from "@/components/atoms/Switch";
import { SettingsSection } from "@/components/molecules/SettingsSection";

/**
 * Squelette visuel : aucun backend. Les champs du profil sont désactivés, « Inviter »
 * ne fait rien, et les interrupteurs ne changent que leur état local.
 */
export function SettingsPage() {
  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <h1 className="text-title font-semibold text-fg sm:text-heading">Settings</h1>
      <ProfileSection />
      <TeamSection />
      <NotificationsSection />
      <IntegrationsSection />
    </div>
  );
}

function ProfileSection() {
  return (
    <SettingsSection
      title="Profil"
      description="Ces informations viennent de votre fournisseur d'identité et ne sont pas modifiables ici."
    >
      <div className="flex flex-col gap-6 sm:flex-row sm:items-start">
        <span
          role="img"
          aria-label="Avatar de Maxim"
          className="inline-flex size-16 shrink-0 items-center justify-center rounded-full bg-avatar text-title font-semibold text-fg-secondary"
        >
          M
        </span>
        <div className="grid flex-1 gap-4 sm:grid-cols-2">
          <Input label="Nom" defaultValue="Maxim" disabled />
          <Input label="E-mail" type="email" defaultValue="maxim@acme-corp.com" mono disabled />
        </div>
      </div>
    </SettingsSection>
  );
}

function TeamSection() {
  return (
    <SettingsSection
      title="Équipe"
      description="Les personnes qui reçoivent les alertes et peuvent traiter les incidents."
    >
      <div className="flex flex-col items-center gap-4 rounded-control bg-bg-well px-4 py-8 text-center">
        <Users aria-hidden="true" className="size-6 text-fg-muted" />
        <div className="flex flex-col gap-1">
          <p className="text-body font-medium text-fg">Aucun membre pour l&apos;instant</p>
          <p className="text-body-sm text-fg-secondary">
            Invitez vos collègues pour partager la gestion des incidents.
          </p>
        </div>
        <Button variant="secondary" icon={<UserPlus />}>
          Inviter un membre
        </Button>
      </div>
    </SettingsSection>
  );
}

interface ToggleRowProps {
  label: string;
  description: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

function ToggleRow({ label, description, checked, onChange }: ToggleRowProps) {
  const uid = useId();
  const labelId = `${uid}-label`;
  const descId = `${uid}-desc`;
  return (
    <li className="flex items-center justify-between gap-4 py-4 first:pt-0 last:pb-0">
      <div className="flex min-w-0 flex-col gap-0.5">
        <p id={labelId} className="text-body font-medium text-fg">
          {label}
        </p>
        <p id={descId} className="text-body-sm text-fg-secondary">
          {description}
        </p>
      </div>
      <Switch checked={checked} onChange={onChange} labelledBy={labelId} describedBy={descId} />
    </li>
  );
}

function NotificationsSection() {
  const [email, setEmail] = useState(true);
  const [slack, setSlack] = useState(false);
  const [criticalOnly, setCriticalOnly] = useState(true);

  return (
    <SettingsSection
      title="Notifications"
      description="Choisissez où et pour quoi vous êtes prévenu."
    >
      <ul className="divide-y divide-white/[0.06]">
        <ToggleRow
          label="E-mail"
          description="Un résumé de chaque incident, envoyé à votre adresse."
          checked={email}
          onChange={setEmail}
        />
        <ToggleRow
          label="Slack"
          description="Les alertes dans le canal #sec-alerts, dès leur détection."
          checked={slack}
          onChange={setSlack}
        />
        <ToggleRow
          label="Critiques uniquement"
          description="Ne vous notifier que pour les incidents de niveau Critique."
          checked={criticalOnly}
          onChange={setCriticalOnly}
        />
      </ul>
    </SettingsSection>
  );
}

function IntegrationsSection() {
  return (
    <SettingsSection
      title="Intégrations"
      description="Les sources cloud connectées (AWS, GCP, GitHub) se gèrent depuis la page Sources."
    >
      <Link
        href="/sources"
        className="inline-flex items-center gap-1.5 text-body-sm font-medium text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50"
      >
        Gérer les sources
        <ArrowRight aria-hidden="true" className="size-4" />
      </Link>
    </SettingsSection>
  );
}
