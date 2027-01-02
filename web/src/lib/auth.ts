import { MOCK } from "@/lib/mock/enabled";
import { pb } from "@/lib/pb";

const TOKEN_KEY = "imtrex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

function secureCookieFlag(): string {
  return typeof window !== "undefined" && window.location.protocol === "https:" ? "; Secure" : "";
}

function syncLegacyAuth(token: string): void {
  if (typeof window === "undefined") return;
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
    // shortcut: client-set cookie is not HttpOnly because auth reads localStorage; upgrade when auth moves off localStorage to server-set HttpOnly cookies
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax${secureCookieFlag()}`;
  } else {
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0; SameSite=Lax${secureCookieFlag()}`;
  }
}

if (typeof window !== "undefined") {
  pb.authStore.onChange((token) => syncLegacyAuth(token), true);
  if (pb.authStore.token) syncLegacyAuth(pb.authStore.token);
}

export const auth = {
  getToken(): string | null {
    const token = pb.authStore.token || (MOCK ? "mock-demo" : "");
    if (!token) return null;
    syncLegacyAuth(token);
    return token;
  },

  setToken(token: string): void {
    pb.authStore.save(token, pb.authStore.record);
    syncLegacyAuth(token);
  },

  clearToken(): void {
    pb.authStore.clear();
    syncLegacyAuth("");
  },

  async logout(): Promise<void> {
    const token = this.getToken();
    if (token && !MOCK) {
      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          credentials: "same-origin",
          keepalive: true,
        });
      } catch {
        // Local sign-out still completes when the backend is unreachable.
      }
    }
    this.clearToken();
  },

  getCurrentUser(): CurrentUser | null {
    const record = pb.authStore.record;
    if (record) {
      const username = String(record.username ?? record.email ?? "IMTREX");
      return {
        id: String(record.id ?? "mockuser00000001"),
        name: username,
        username,
        email: String(record.email ?? ""),
        avatar: "",
        role: "operator",
      };
    }
    const token = pb.authStore.token;
    if (!token) {
      if (MOCK)
        return { id: "mockuser00000001", name: "IMTREX", username: "IMTREX", email: "", avatar: "", role: "operator" };
      return null;
    }
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))) as {
        sub?: string;
        id?: string;
      };
      const username = payload.sub ?? "IMTREX";
      return {
        id: payload.id ?? "mockuser00000001",
        name: username,
        username,
        email: "",
        avatar: "",
        role: "operator",
      };
    } catch {
      return null;
    }
  },
};
