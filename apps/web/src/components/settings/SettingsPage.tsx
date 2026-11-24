"use client";

import { useId, useRef, useState } from "react";
import Link from "next/link";
import { ArrowRight, UserPlus } from "lucide-react";
import { Badge } from "@/components/atoms/Badge";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";
import { Switch } from "@/components/atoms/Switch";
import { SettingsSection } from "@/components/molecules/SettingsSection";
import { api } from "@/lib/api/browser";
import type { ApiMe, ApiMember, ApiNotificationPreferences } from "@/lib/types";

interface SettingsPageProps {
  me: ApiMe;
  preferences: ApiNotificationPreferences;
  members: ApiMember[];
}

/**
 * Profil et équipe en lecture seule (pas d'invitation en Phase 1). Les interrupteurs de
 * notification sont enregistrés à chaque changement, avec retour arrière en cas d'erreur.
 */
export function SettingsPage({ me, preferences, members }: SettingsPageProps) {
  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6 px-4 pb-12 pt-2 sm:px-6">
      <h1 className="text-title font-semibold text-fg sm:text-heading">Settings</h1>
      <ProfileSection me={me} />
      <TeamSection members={members} meId={me.id} />
      <NotificationsSection initial={preferences} />
      <IntegrationsSection />
    </div>
  );
}

function ProfileSection({ me }: { me: ApiMe }) {
  const initial = [...me.name.trim()][0]?.toUpperCase() ?? "?";
  return (
    <SettingsSection
      title="Profil"
      description="Ces informations ne sont pas modifiables ici."
    >
      <div className="flex flex-col gap-6 sm:flex-row sm:items-start">
        <span
          role="img"
          aria-label={`Avatar de ${me.name}`}
          className="inline-flex size-16 shrink-0 items-center justify-center rounded-full bg-avatar text-title font-semibold text-fg-secondary"
        >
          {initial}
        </span>
        <div className="grid flex-1 gap-4 sm:grid-cols-2">
          <Input label="Nom" defaultValue={me.name} disabled />
          <Input label="E-mail" type="email" defaultValue={me.email} mono disabled />
        </div>
      </div>
    </SettingsSection>
  );
}

function TeamSection({ members, meId }: { members: ApiMember[]; meId: string }) {
  return (
    <SettingsSection
      title="Équipe"
      description="Les personnes qui reçoivent les alertes et peuvent traiter les incidents."
    >
      <ul className="flex flex-col divide-y divide-white/[0.06] rounded-control bg-bg-well">
        {members.map((member) => (
          <li key={member.id} className="flex items-center gap-3 px-4 py-3">
            <span aria-hidden="true" className="size-8 shrink-0 rounded-full bg-avatar" />
            <div className="flex min-w-0 flex-1 flex-col">
              <p className="truncate text-body-sm font-medium text-fg">
                {member.name}
                {member.id === meId ? <span className="font-normal text-fg-secondary"> (vous)</span> : null}
              </p>
              <p className="truncate font-mono text-caption text-fg-secondary">{member.email}</p>
            </div>
            <span className="text-body-sm text-fg-secondary">
              {member.role === "owner" ? "Propriétaire" : "Membre"}
            </span>
          </li>
        ))}
      </ul>
      <div className="mt-4 flex items-center gap-3">
        {/* Les invitations arrivent après la Phase 1 : le bouton est visible mais inactif. */}
        <Button variant="secondary" icon={<UserPlus />} disabled>
          Inviter un membre
        </Button>
        <span className="text-body-sm text-fg-secondary">Bientôt disponible.</span>
      </div>
    </SettingsSection>
  );
}

interface ToggleRowProps {
  label: string;
  description: string;
  /** Fonctionnalité pas encore livrée : badge « Bientôt », le réglage reste enregistrable. */
  soon?: boolean;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

function ToggleRow({ label, description, soon = false, checked, onChange }: ToggleRowProps) {
  const uid = useId();
  const labelId = `${uid}-label`;
  const descId = `${uid}-desc`;
  return (
    <li className="flex items-center justify-between gap-4 py-4 first:pt-0 last:pb-0">
      <div className="flex min-w-0 flex-col gap-0.5">
        <p id={labelId} className="flex items-center gap-2 text-body font-medium text-fg">
          {label}
          {soon ? <Badge variant="neutral">Bientôt</Badge> : null}
        </p>
        <p id={descId} className="text-body-sm text-fg-secondary">
          {description}
        </p>
      </div>
      <Switch checked={checked} onChange={onChange} labelledBy={labelId} describedBy={descId} />
    </li>
  );
}

function NotificationsSection({ initial }: { initial: ApiNotificationPreferences }) {
  const [prefs, setPrefs] = useState(initial);
  const [failed, setFailed] = useState(false);
  const confirmed = useRef(initial);
  const wanted = useRef(initial);
  const queue = useRef<Promise<void>>(Promise.resolve());

  // Un appel à la fois ; la dernière valeur voulue l'emporte, retour à la dernière confirmée si échec.
  const change = (key: keyof ApiNotificationPreferences, value: boolean) => {
    wanted.current = { ...wanted.current, [key]: value };
    setPrefs(wanted.current);
    setFailed(false);
    queue.current = queue.current.then(async () => {
      const target = wanted.current;
      if (JSON.stringify(target) === JSON.stringify(confirmed.current)) return;
      try {
        confirmed.current = await api.put<ApiNotificationPreferences>(
          "/me/notification-preferences",
          target,
        );
      } catch {
        wanted.current = confirmed.current;
        setPrefs(confirmed.current);
        setFailed(true);
      }
    });
  };

  return (
    <SettingsSection
      title="Notifications"
      description="Choisissez où et pour quoi vous êtes prévenu."
    >
      <ul className="divide-y divide-white/[0.06]">
        <ToggleRow
          label="E-mail"
          description="Les envois arriveront au lancement. Votre préférence est déjà enregistrée."
          soon
          checked={prefs.email}
          onChange={(v) => change("email", v)}
        />
        <ToggleRow
          label="Slack"
          description="Les envois arriveront au lancement. Votre préférence est déjà enregistrée."
          soon
          checked={prefs.slack}
          onChange={(v) => change("slack", v)}
        />
        <ToggleRow
          label="Critiques uniquement"
          description="S'appliquera aux envois à venir : ne vous notifier que pour les incidents critiques."
          soon
          checked={prefs.criticalOnly}
          onChange={(v) => change("criticalOnly", v)}
        />
      </ul>
      <p role="alert" className="mt-3 text-body-sm text-fg-secondary empty:hidden">
        {failed ? "Le réglage n'a pas pu être enregistré : il est revenu à sa valeur précédente." : null}
      </p>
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
