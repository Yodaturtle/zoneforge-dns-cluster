<script lang="ts">
  import LanguageSwitch from "$lib/components/LanguageSwitch.svelte";
  import { t } from "$lib/i18n";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { ApiError } from "$lib/api/client";
  import { api } from "$lib/api/client";
  import Field from "$lib/components/Field.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import { LOCAL_LOGIN, SSO_START, ssoErrorMessage } from "./sso";
  import {
    assertionBody, isCancellation, lastLoginMethod, rememberLoginMethod,
    requestOptions, shouldPromptForPasskey,
  } from "./passkey-login";
  import { onDestroy, untrack } from "svelte";

  // The address says how the page was opened: with the local link, after a
  // sign-out or after a failed central sign-in. Read once - later changes of
  // the address do not affect this page.
  const query = new URLSearchParams(window.location.search);
  const localRequested = query.get("local") === "1";
  const ssoErrorCode = query.get("sso_error") ?? "";
  const signedOut = window.location.pathname === "/logged-out" || query.get("signed_out") === "1" || auth.signedOut;
  // The provider did not answer: that is not the person's fault, and the next
  // attempt may already succeed.
  const unreachable = ssoErrorCode === "sso_unreachable";

  let sso = $derived(auth.instance?.sso);
  let ssoEnabled = $derived(sso?.enabled ?? false);

  // Redirect straight to the provider. Not after a sign-out and not after an
  // error - both would lead in a circle.
  let forwarding = $derived(
    sso?.mode === "enforced" && !localRequested && !ssoErrorCode && !signedOut,
  );
  let showLocalForm = $derived(!ssoEnabled || sso?.mode === "optional" || localRequested);

  $effect(() => {
    if (forwarding) {
      window.location.assign(SSO_START);
      return;
    }
    // Error and sign-out hint apply to this one visit. In the address they
    // would survive a reload.
    if (ssoErrorCode || query.get("signed_out")) {
      const rest = new URLSearchParams(window.location.search);
      rest.delete("sso_error");
      rest.delete("signed_out");
      const search = rest.toString();
      window.history.replaceState(null, "", window.location.pathname + (search ? `?${search}` : ""));
    }
  });

  function startSso() {
    busy = true;
    rememberLoginMethod("sso");
    window.location.assign(SSO_START);
  }

  let username = $state("");
  let password = $state("");
  let code = $state("");
  let needsCode = $state(false);
  let error = $state("");
  let busy = $state(false);
  let forgotOpen = $state(false);
  let resetUsername = $state("");
  let resetRequested = $state(false);

  // Browser and instance must both support it. Without information from the
  // instance the button stays; the page then requests nothing on its own.
  let passkeysAvailable = $derived(
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    window.isSecureContext &&
    auth.instance?.passkeys_available !== false,
  );

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";
    busy = true;

    try {
      await auth.login(username, password, code);
      rememberLoginMethod("password");
      router.go("/dashboard", { replace: true });
    } catch (caught) {
      if (caught instanceof ApiError && caught.code === "totp_required") {
        // The password was right; only the second factor is missing.
        needsCode = true;
        error = t("auth.login.code_required");
      } else {
        error = caught instanceof Error ? caught.message : t("auth.error.sign_in_failed");
        password = "";
      }
    } finally {
      busy = false;
    }
  }


  async function requestPasswordReset() {
    if (!resetUsername.trim()) return;
    busy = true;
    try {
      await api.post("/api/v1/auth/password-reset/request", { username: resetUsername.trim() });
      resetRequested = true;
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("auth.reset.request_failed");
      forgotOpen = false;
    } finally {
      busy = false;
    }
  }

  // --- Passkeys ------------------------------------------------------------
  //
  // Two ways lead to the same completion: the browser dialog (on button press
  // or, if configured, when the page opens) and the suggestions in the user
  // name field offered by browsers and password managers while a request is
  // waiting in the background.

  // The server binds each challenge to the browser by cookie; the newest
  // cookie wins. Two requests must therefore not overtake each other.
  let challengeQueue: Promise<unknown> = Promise.resolve();
  function nextChallenge(): Promise<unknown> {
    const request = challengeQueue.then(() => api.post("/api/v1/auth/passkey/login/begin"));
    challengeQueue = request.catch(() => undefined);
    return request;
  }

  let suggestions: AbortController | null = null;
  let suggestionsTimer: ReturnType<typeof setTimeout> | undefined;
  let leaving = false;

  // A challenge is valid for five minutes. The waiting request is renewed
  // before that.
  const SUGGESTIONS_REFRESH_MS = 4 * 60 * 1000;

  // A chosen suggestion the server rejects may be tried again - but not
  // endlessly: if something answers the waiting request without a person
  // involved, a loop would result.
  const SUGGESTION_ATTEMPTS = 3;
  let rejectedSuggestions = 0;

  function stopSuggestions() {
    clearTimeout(suggestionsTimer);
    suggestions?.abort();
    suggestions = null;
  }

  async function startSuggestions() {
    stopSuggestions();
    if (leaving || !passkeysAvailable || !showLocalForm) return;
    if (rejectedSuggestions >= SUGGESTION_ATTEMPTS) return;

    const available = await window.PublicKeyCredential.isConditionalMediationAvailable?.()
      .catch(() => false);
    if (!available || leaving || busy || suggestions) return;

    const controller = new AbortController();
    suggestions = controller;
    suggestionsTimer = setTimeout(() => { if (!busy) void startSuggestions(); }, SUGGESTIONS_REFRESH_MS);

    try {
      const publicKey = requestOptions(await nextChallenge());
      if (controller.signal.aborted) return;

      const assertion = (await navigator.credentials.get({
        publicKey, mediation: "conditional", signal: controller.signal,
      })) as PublicKeyCredential | null;
      if (!assertion || controller.signal.aborted) return;

      clearTimeout(suggestionsTimer);
      suggestions = null;
      busy = true;
      error = "";
      await finishPasskeyLogin(assertion);
    } catch (caught) {
      if (controller.signal.aborted || isCancellation(caught)) return;
      if (busy) {
        // The passkey was chosen but not accepted.
        error = caught instanceof Error ? caught.message : t("auth.passkey.not_accepted");
        busy = false;
        suggestions = null;
        clearTimeout(suggestionsTimer);
        rejectedSuggestions += 1;
        if (rejectedSuggestions < SUGGESTION_ATTEMPTS) void startSuggestions();
      }
      // Otherwise: suggestions are an extra. Without them the button stays.
    }
  }

  async function finishPasskeyLogin(assertion: PublicKeyCredential) {
    await auth.loginWithPasskey(assertionBody(assertion));
    rememberLoginMethod("passkey");
    leaving = true;
    router.go("/dashboard", { replace: true });
  }

  /** Browser dialog. unasked: the page asks on its own. */
  async function loginWithPasskey(unasked = false) {
    stopSuggestions();
    error = "";
    busy = true;

    try {
      const publicKey = requestOptions(await nextChallenge());
      const assertion = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
      if (!assertion) throw new Error(t("auth.passkey.none_selected_short"));
      await finishPasskeyLogin(assertion);
    } catch (caught) {
      if (isCancellation(caught)) {
        // Opened unasked and closed: nothing to say about it.
        error = unasked ? "" : t("auth.passkey.login_aborted");
      } else {
        error = caught instanceof Error ? caught.message : t("auth.passkey.not_accepted");
      }
    } finally {
      busy = false;
      if (!leaving) void startSuggestions();
    }
  }

  // Once per page visit, as soon as it is clear what the page shows.
  let passkeysStarted = false;
  $effect(() => {
    if (passkeysStarted || !auth.instance || forwarding) return;
    if (!showLocalForm || !passkeysAvailable) return;
    passkeysStarted = true;

    const prompt = shouldPromptForPasskey({
      enabled: auth.instance.passkey_prompt ?? false,
      supported: passkeysAvailable,
      localForm: showLocalForm,
      forwarding,
      signedOut,
      ssoError: ssoErrorCode !== "",
      lastMethod: lastLoginMethod(),
    });
    untrack(() => { void (prompt ? loginWithPasskey(true) : startSuggestions()); });
  });

  onDestroy(() => {
    leaving = true;
    stopSuggestions();
  });
</script>

<div class="centered">
  <div class="auth-card">
    <div class="auth-head">
      <img class="auth-logo" src="/logo-192.png" alt={t("app.name")} width="56" height="56" />
      <h1 class="auth-title">{t("auth.login.submit")}</h1>
      {#if auth.instance?.instance_name}
        <p class="auth-sub">{auth.instance.instance_name}</p>
      {/if}
    </div>

    {#if forwarding}
      <p class="message info">{t("auth.login.redirecting")}</p>
    {:else}
    {#if ssoErrorCode}
      <p class="message error">{ssoErrorMessage(ssoErrorCode, sso?.provider_name ?? "")}</p>
    {:else if signedOut}
      <p class="message info">{t("auth.login.signed_out")}</p>
    {:else if auth.sessionExpired}
      <p class="message info">{t("auth.login.session_expired")}</p>
    {/if}

    {#if ssoEnabled && !showLocalForm}
      <button type="button" class="btn primary block" disabled={busy} onclick={startSso} data-testid="sso-start">
        {unreachable ? t("common.action.retry") : sso?.button_label}
      </button>
      <div class="auth-forgot">
        <a class="linkish" href={LOCAL_LOGIN}>{t("sso.local_sign_in")}</a>
      </div>
    {/if}

    {#if showLocalForm}
    <form onsubmit={submit}>
      <Field label={t("users.field.username")}>
        <input type="text" bind:value={username} autocomplete="username webauthn" required />
      </Field>

      <Field label={t("account.password.label")}>
        <input type="password" bind:value={password} autocomplete="current-password" required />
      </Field>

      {#if needsCode}
        <Field label={t("account.mfa.code_from_app")}
               hint={t("auth.login.recovery_hint")}>
          <input type="text" bind:value={code} inputmode="numeric" autocomplete="one-time-code" />
        </Field>
      {/if}

      {#if error}
        <p class="message error">{error}</p>
      {/if}

      <button type="submit" class="btn primary block" disabled={busy}>
        {busy ? "…" : t("auth.login.submit")}
      </button>
    </form>

    {#if auth.instance?.password_reset_available}
      <div class="auth-forgot">
        <button type="button" class="linkish" onclick={() => { resetUsername = username; resetRequested = false; forgotOpen = true; }}>{t("auth.login.forgot_password")}</button>
      </div>
    {/if}

    {#if ssoEnabled || passkeysAvailable}
      <div class="auth-alt auth-alt-stack" data-label={t("common.or")}>
        {#if ssoEnabled}
          <button type="button" class="btn secondary block" disabled={busy} onclick={startSso} data-testid="sso-start">
            {unreachable ? t("common.action.retry") : sso?.button_label}
          </button>
        {/if}
        {#if passkeysAvailable}
          <button type="button" class="btn secondary block" disabled={busy} onclick={() => loginWithPasskey()}>
            {t("auth.login.with_passkey")}
          </button>
        {/if}
      </div>
    {/if}
    {/if}
    {/if}

    <p class="auth-version">{t("app.name_version", { version: auth.instance?.version ?? "" })}</p>
    <div class="auth-language"><LanguageSwitch /></div>
  </div>
</div>


<Modal bind:open={forgotOpen} title={t("auth.reset.title")} confirmLabel={resetRequested ? t("common.action.close") : t("auth.reset.request")} {busy}
  onconfirm={() => resetRequested ? (forgotOpen = false) : requestPasswordReset()}
  oncancel={() => (forgotOpen = false)}>
  {#if resetRequested}
    <p class="message ok">{t("auth.reset.requested")}</p>
    <p class="hint">{t("auth.reset.link_validity")}</p>
  {:else}
    <Field label={t("users.field.username")} hint={t("auth.reset.link_target")}>
      <input type="text" bind:value={resetUsername} autocomplete="username" />
    </Field>
    <p class="hint">{t("auth.reset.no_enumeration")}</p>
  {/if}
</Modal>

<style>
  .auth-forgot { margin-top: .65rem; text-align: center; }
  .auth-forgot a { text-decoration: none; }
  .auth-forgot a:hover { color: var(--accent-hover); }
  .auth-alt-stack { display: grid; gap: .6rem; }
</style>
