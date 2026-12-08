// Session state: who is signed in, sign-in / first-admin setup / sign-out.

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, get, onUnauthorized, post, setCsrf, type Me, type User } from "./api";

interface AuthState {
  user: User | null;
  isAdmin: boolean;
  loading: boolean;
  signIn: (username: string, password: string, totp?: string) => Promise<void>;
  signOut: () => Promise<void>;
  refresh: () => Promise<void>;
}

const Ctx = createContext<AuthState | null>(null);

export function useAuth(): AuthState {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const qc = useQueryClient();

  const refresh = async () => {
    try {
      const me = await get<Me>("/api/auth/me");
      setCsrf(me.csrf_token);
      setUser(me.user);
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) throw e;
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    onUnauthorized(() => {
      setUser(null);
      qc.clear();
    });
    refresh().catch(() => setLoading(false));
  }, []);

  const signIn = async (username: string, password: string, totp?: string) => {
    const body: Record<string, string> = { username, password };
    if (totp) body.totp = totp;
    const me = await post<Me>("/api/auth/login", body);
    setCsrf(me.csrf_token);
    qc.clear();
    setUser(me.user);
  };

  const signOut = async () => {
    try {
      await post("/api/auth/logout");
    } finally {
      setCsrf("");
      qc.clear();
      setUser(null);
    }
  };

  return (
    <Ctx.Provider value={{ user, isAdmin: user?.role === "admin", loading, signIn, signOut, refresh }}>
      {children}
    </Ctx.Provider>
  );
}
