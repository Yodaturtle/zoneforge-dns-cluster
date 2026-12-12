// Sign-in state.
//
// Svelte 5 runes: the state lives in an object so it can be referenced across
// module boundaries. An exported `let` with $state would only be a copy on
// import.

import { isLanguage, language, SOURCE_LANGUAGE, t, useLanguage, type Language } from "$lib/i18n";
import { preferences } from "$lib/stores/preferences.store.svelte";
import { api, ApiError, setCsrfToken, setSessionExpiredHandler } from "$lib/api/client";
import type { CurrentUser, InstanceStatus } from "$lib/api/types";
import { router } from "$lib/navigation/router.svelte";

class AuthStore {
  user = $state<CurrentUser | null>(null);
  instance = $state<InstanceStatus | null>(null);
  ready = $state(false);
  sessionExpired = $state(false);
  /**
   * Signed out deliberately just now. The sign-in page then does not
   * redirect to single sign-on immediately - otherwise signing out would sign
   * you in again at the same moment.
   */
  signedOut = $state(false);

  get isAdmin(): boolean {
    return this.user?.system_admin ?? this.user?.is_global_admin ?? false;
  }

  get hasGlobalZoneAccess(): boolean {
    return this.user?.global_zone_access ?? false;
  }

  get signedIn(): boolean {
    return this.user !== null;
  }

  /** load determines whether a session exists and whether the instance is set up. */
  async load(): Promise<void> {
    try {
      this.instance = await api.get<InstanceStatus>("/api/v1/status");
    } catch {
      this.instance = null;
    }

    try {
      const me = await api.get<CurrentUser>("/api/v1/auth/me");
      this.user = me;
      setCsrfToken(me.csrf_token);
    } catch (error) {
      if (!(error instanceof ApiError) || !error.unauthenticated) {
        // An error other than "not signed in" is a fault and must not be
        // treated as a silent sign-out.
        console.error(t("auth.error.state_not_loaded"), error);
      }
      this.user = null;
    }

    if (await this.applyLanguage()) return;
    this.ready = true;
  }

  /**
   * The language that applies now: the one of the account, on the sign-in
   * pages the one chosen in this browser, otherwise the one of the
   * installation.
   */
  get effectiveLanguage(): Language {
    const installation = isLanguage(this.instance?.language) ? this.instance.language : SOURCE_LANGUAGE;
    if (this.user) return isLanguage(this.user.language) ? this.user.language : installation;
    const chosen = preferences.current.language;
    return isLanguage(chosen) ? chosen : installation;
  }

  /**
   * Switches to the language that applies. Texts already on the page would
   * keep theirs, so once the interface is showing the page is loaded again.
   * Returns true when that reload is under way.
   */
  private async applyLanguage(): Promise<boolean> {
    const next = this.effectiveLanguage;
    if (preferences.current.lastLanguage !== next) preferences.update({ lastLanguage: next });
    if (next === language()) return false;
    if (this.ready) {
      window.location.reload();
      return true;
    }
    await useLanguage(next);
    return false;
  }

  /** Chooses the language of the sign-in pages in this browser. */
  chooseLanguage(next: Language): void {
    preferences.update({ language: next, lastLanguage: next });
    window.location.reload();
  }

  /** Stores the language of the own account; empty follows the installation. */
  async setAccountLanguage(next: Language | ""): Promise<void> {
    await api.put("/api/v1/account/language", { language: next });
    if (this.user) this.user = { ...this.user, language: next };
    await this.applyLanguage();
  }

  /**
   * refreshInstance reloads the instance status without touching the sign-in
   * state. The sign-in page depends on it: whether there is a single sign-on
   * button is decided there.
   */
  async refreshInstance(): Promise<void> {
    try {
      this.instance = await api.get<InstanceStatus>("/api/v1/status");
    } catch {
      // The previous state stays; the sign-in page keeps working with it.
    }
  }

  async login(username: string, password: string, code: string): Promise<void> {
    this.sessionExpired = false;
    const result = await api.post<{ csrf_token: string }>("/api/v1/auth/login", {
      username,
      password,
      code: code || undefined,
    });

    setCsrfToken(result.csrf_token);
    await this.load();
  }

  async loginWithPasskey(assertion: unknown): Promise<void> {
    this.sessionExpired = false;
    const result = await api.post<{ csrf_token: string }>(
      "/api/v1/auth/passkey/login/finish", assertion);

    setCsrfToken(result.csrf_token);
    await this.load();
  }

  expireSession(): void {
    if (!this.user) return;
    this.user = null;
    this.sessionExpired = true;
    setCsrfToken("");
    void this.refreshInstance();
    router.go("/", { replace: true });
  }

  async logout(): Promise<void> {
    let providerLogout = "";
    try {
      const result = await api.post<{ provider_logout_url?: string }>("/api/v1/auth/logout");
      providerLogout = result?.provider_logout_url ?? "";
    } finally {
      this.user = null;
      this.sessionExpired = false;
      this.signedOut = true;
      setCsrfToken("");
    }

    // The session at the identity provider ends on its page; it then
    // redirects back here.
    if (providerLogout) {
      window.location.assign(providerLogout);
      return;
    }
    await this.refreshInstance();
    router.go("/", { replace: true });
  }
}

export const auth = new AuthStore();
setSessionExpiredHandler(() => auth.expireSession());
