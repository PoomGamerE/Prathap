import { createContext, useContext } from "react";
import type { Start } from "./api";

export interface Session {
  start: Start;
  refresh: () => Promise<void>;
  go: (path: string) => void;
}

export const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("no session");
  return session;
}

export const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
