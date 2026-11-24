import type { ReactNode } from "react";

/** Écrans d'authentification : une colonne centrée sur le quadrillage du fond, sans sidebar. */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <main
      id="main"
      tabIndex={-1}
      className="flex min-h-screen flex-col items-center justify-center gap-8 px-4 py-12 focus:outline-none"
    >
      <p className="text-subtitle font-semibold text-fg">ClearSOC</p>
      <div className="w-full max-w-[400px]">{children}</div>
    </main>
  );
}
