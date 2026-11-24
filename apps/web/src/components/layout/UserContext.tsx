"use client";

import { createContext, useContext, type ReactNode } from "react";

export interface SessionUser {
  name: string;
  email: string;
}

const UserContext = createContext<SessionUser | null>(null);

/** Posé par le layout des écrans (lecture de `/me` côté serveur) ; lu par la sidebar. */
export function UserProvider({ user, children }: { user: SessionUser; children: ReactNode }) {
  return <UserContext.Provider value={user}>{children}</UserContext.Provider>;
}

export function useUser(): SessionUser | null {
  return useContext(UserContext);
}
