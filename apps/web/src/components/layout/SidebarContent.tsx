import { SidebarNav } from "./SidebarNav";

/** Contenu commun à la sidebar desktop et au drawer mobile. */
export function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col gap-6 py-5">
      <div className="px-6 text-subtitle font-semibold text-fg">ClearSOC</div>
      <SidebarNav onNavigate={onNavigate} />
      <div className="flex items-center gap-3 px-6">
        <span aria-hidden="true" className="size-8 shrink-0 rounded-full bg-avatar" />
        <span className="text-body-sm font-medium text-fg">Maxim</span>
      </div>
    </div>
  );
}
