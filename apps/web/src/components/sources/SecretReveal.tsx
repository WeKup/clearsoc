"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/atoms/Button";
import { Input } from "@/components/atoms/Input";

interface SecretRevealProps {
  /** URL complète à appeler (base publique de l'API + chemin renvoyé par l'API). */
  url: string;
  secret: string;
  onDone: () => void;
}

type Copied = "url" | "secret" | "failed" | null;

/**
 * Écran final d'une source webhook : URL et secret en lecture seule, avec « Copier ».
 * Le secret n'existe que dans l'état de ce composant : il disparaît à la fermeture, n'est
 * ni stocké, ni mis dans une URL, ni journalisé, et l'API ne le renverra plus.
 */
export function SecretReveal({ url, secret, onDone }: SecretRevealProps) {
  const [copied, setCopied] = useState<Copied>(null);

  async function copy(what: "url" | "secret", value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(what);
    } catch {
      setCopied("failed");
    }
  }

  return (
    <div className="mt-6 flex flex-col gap-4">
      <ReadOnlyRow
        label="URL du webhook"
        value={url}
        done={copied === "url"}
        onCopy={() => copy("url", url)}
      />
      <ReadOnlyRow
        label="Secret de signature"
        value={secret}
        done={copied === "secret"}
        onCopy={() => copy("secret", secret)}
        autoFocus
      />
      <p className="text-body-sm text-fg">Ce secret ne sera plus affiché. Copiez-le maintenant.</p>
      <p role="status" className="text-body-sm text-fg-secondary empty:hidden">
        {copied === "failed" ? "Copie impossible : sélectionnez le texte et copiez-le à la main." : null}
        {copied === "url" ? "URL copiée." : null}
        {copied === "secret" ? "Secret copié." : null}
      </p>
      <p className="text-body-sm text-fg-secondary">
        Chaque appel au webhook doit être signé avec ce secret.
      </p>
      <div className="mt-2 flex justify-end">
        <Button onClick={onDone}>J&apos;ai copié le secret</Button>
      </div>
    </div>
  );
}

function ReadOnlyRow({
  label,
  value,
  done,
  onCopy,
  autoFocus = false,
}: {
  label: string;
  value: string;
  done: boolean;
  onCopy: () => void;
  autoFocus?: boolean;
}) {
  return (
    <div className="flex items-end gap-2">
      <div className="min-w-0 flex-1">
        <Input
          label={label}
          value={value}
          readOnly
          mono
          spellCheck={false}
          autoComplete="off"
          data-autofocus={autoFocus ? "" : undefined}
          onFocus={(e) => e.currentTarget.select()}
        />
      </div>
      <Button
        variant="secondary"
        icon={done ? <Check /> : <Copy />}
        onClick={onCopy}
        aria-label={`Copier : ${label}`}
      >
        {done ? "Copié" : "Copier"}
      </Button>
    </div>
  );
}
