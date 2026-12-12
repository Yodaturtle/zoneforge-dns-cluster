<script lang="ts">
  import { t } from "$lib/i18n";
  import { mailMode } from "$lib/stores/mail.store.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";
  import { preferences } from "$lib/stores/preferences.store.svelte";

  import Sidebar from "$lib/components/Sidebar.svelte";
  import Toasts from "$lib/components/Toasts.svelte";
  import StepUpDialog from "$lib/components/StepUpDialog.svelte";
  import { pendingStepUp } from "$lib/stores/stepup.store.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";

  import LoginPage from "$features/auth/LoginPage.svelte";
  import ResetPasswordPage from "$features/auth/ResetPasswordPage.svelte";
  import SetupPage from "$features/auth/SetupPage.svelte";
  import SsoConfirmedPage from "$features/auth/SsoConfirmedPage.svelte";
  import DashboardPage from "$features/dashboard/DashboardPage.svelte";
  import ZonesPage from "$features/zones/ZonesPage.svelte";
  import RecordSearchPage from "$features/zones/RecordSearchPage.svelte";
  import TemplatesPage from "$features/zones/TemplatesPage.svelte";
  import ZoneDetailPage from "$features/zones/ZoneDetailPage.svelte";
  import InfrastructurePage from "$features/infrastructure/InfrastructurePage.svelte";
  import NodeDetailPage from "$features/infrastructure/NodeDetailPage.svelte";
  import ClusterDetailPage from "$features/infrastructure/ClusterDetailPage.svelte";
  import LogsPage from "$features/logs/LogsPage.svelte";
  import UsersPage from "$features/users/UsersPage.svelte";
  import NotificationsPage from "$features/notifications/NotificationsPage.svelte";
  import FederationPage from "$features/federation/FederationPage.svelte";
  import SettingsPage from "$features/settings/SettingsPage.svelte";
  import AccountPage from "$features/account/AccountPage.svelte";

  let navOpen = $state(false);

  // The router starts only once the sign-in state is known: otherwise a
  // detail page would load before it is clear whether anybody is signed in.
  $effect(() => {
    void auth.load().then(() => router.start());
  });

  $effect(() => {
    // Follow the operating system when the theme is set to it.
    if (preferences.current.theme !== "system") return;

    const media = window.matchMedia("(prefers-color-scheme: light)");
    const apply = () => preferences.apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  });

  let route = $derived(router.current);
  let blockedAdminRoute = $derived(Boolean(auth.ready && auth.signedIn && !auth.isAdmin && route.adminOnly));

  // The sidebar is only navigation, never authorization. A bookmarked or
  // manually entered administrator URL must be rejected just as consistently
  // as the corresponding API endpoint. Server-side permission checks remain
  // authoritative; this guard prevents restricted pages from rendering at all.
  $effect(() => {
    if (!auth.ready || !auth.signedIn || auth.isAdmin) return;
    if (route.adminOnly) {
      router.go("/dashboard", { replace: true });
    }
  });

  // The operating mode of mail is shown to administrators while messages
  // are only simulated.
  $effect(() => {
    if (auth.ready && auth.signedIn && auth.isAdmin) void mailMode.refresh();
  });

  // The addresses of the sign-in page belong to nobody who is signed in.
  $effect(() => {
    if (auth.ready && auth.signedIn && (route.name === "login" || route.name === "logged-out")) {
      router.go("/", { replace: true });
    }
  });

  function routeTitle(): string {
    switch (route.name) {
      case "dashboard": return t("nav.dashboard");
      case "password-reset": return t("auth.reset.title");
      case "zones": return t("terms.zones");
      case "record-search": return t("page_title.record_search");
      case "templates": return t("page_title.templates");
      case "zone": return t("terms.zones");
      case "zone-record": return t("page_title.record_edit");
      case "infrastructure": {
        const label = route.params.tab === "clusters"
          ? t("terms.clusters")
          : route.params.tab === "certificates"
            ? t("infrastructure.tab.api_security")
            : route.params.tab === "nodes"
              ? t("terms.nodes")
              : t("nav.infrastructure");
        return t("page_title.infrastructure_tab", { tab: label });
      }
      case "node": return t("nav.infrastructure");
      case "cluster": return t("nav.infrastructure");
      case "logs": {
        const labels: Record<string, string> = {
          events: t("logs.tab.events"),
          activities: t("logs.tab.events"),
          audit: t("logs.tab.events"),
          logins: t("logs.tab.sign_ins"),
          runtime: t("logs.tab.system"),
        };
        return route.params.tab ? t("page_title.logs_tab", { tab: labels[route.params.tab] ?? route.params.tab }) : t("nav.logs");
      }
      case "users": return route.params.tab === "groups" ? t("page_title.users_groups") : t("nav.users");
      case "notifications": return t("nav.notifications");
      case "connections": {
        const labels: Record<string, string> = {
          overview: t("nav.overview"),
          incoming: t("connections.tab.incoming"),
          outgoing: t("connections.tab.outgoing"),
          acme: t("connections.tab.acme"),
        };
        return route.params.tab ? t("page_title.connections_tab", { tab: labels[route.params.tab] ?? route.params.tab }) : t("nav.connections");
      }
      case "settings": {
        const labels: Record<string, string> = { retention: t("settings.tab.retention"), "sign-in": t("nav.sign_in"), mail: t("settings.tab.mail"), privacy: t("privacy.tab") };
        return route.params.tab && labels[route.params.tab] ? t("page_title.settings_tab", { tab: labels[route.params.tab] }) : t("nav.settings");
      }
      case "account": return t("nav.account");
      default: return "";
    }
  }

  let browserTitle = $derived.by(() => {
    const instance = auth.instance?.instance_name?.trim() || t("app.name");
    const page = blockedAdminRoute ? t("nav.dashboard") : routeTitle();
    return page ? `${instance} – ${page}` : instance;
  });
</script>

<svelte:head>
  <title>{browserTitle}</title>
</svelte:head>

{#if !auth.ready}
  <div class="centered">
    <LoadingState what={t("app.name")} rows={2} />
  </div>
{:else if auth.instance?.setup_required}
  <SetupPage />
{:else if route.name === "password-reset"}
  <ResetPasswordPage />
{:else if route.name === "sso-confirmed"}
  <SsoConfirmedPage />
{:else if !auth.signedIn}
  <LoginPage />
{:else}
  <div class="app" class:nav-open={navOpen}>
    <Sidebar open={navOpen} onnavigate={() => (navOpen = false)} />

    <main>
      {#if auth.isAdmin && mailMode.mode === "simulation"}
        <div class="message warn mail-simulation" data-testid="mail-simulation-banner">
          <strong>{t("mail.banner.simulation")}</strong>
          <a class="small" href="/settings/mail" onclick={(event) => { event.preventDefault(); router.go("/settings/mail"); }}>{t("mail.banner.open_settings")}</a>
        </div>
      {/if}
      {#if auth.isAdmin && auth.user && auth.user.auth_source !== "sso" && !auth.user.totp_enabled && !auth.user.passkey_count}
        <div class="message warn totp-warning">
          <strong>{t("account.mfa.missing_title")}</strong>
          <div class="small">
            {t("account.mfa.missing_detail")}
          </div>
        </div>
      {/if}

      <button
        type="button"
        class="btn ghost small menu-toggle"
        aria-label={t("nav.navigation")}
        onclick={() => (navOpen = !navOpen)}
      >☰</button>

      {#if blockedAdminRoute}
        <DashboardPage />
      {:else if route.name === "dashboard"}
        <DashboardPage />
      {:else if route.name === "zones"}
        <ZonesPage />
      {:else if route.name === "record-search"}
        <RecordSearchPage />
      {:else if route.name === "templates"}
        <TemplatesPage />
      {:else if route.name === "zone"}
        <ZoneDetailPage zoneId={route.params.id} tab={route.params.tab ?? "records"} />
      {:else if route.name === "zone-record"}
        <ZoneDetailPage
          zoneId={route.params.id}
          tab="records"
          editName={route.params.record}
          editType={route.params.type}
        />
      {:else if route.name === "infrastructure"}
        <InfrastructurePage tab={route.params.tab ?? "nodes"} />
      {:else if route.name === "node"}
        <NodeDetailPage nodeId={route.params.id} />
      {:else if route.name === "cluster"}
        <ClusterDetailPage clusterId={route.params.id} />
      {:else if route.name === "logs"}
        <LogsPage tab={route.params.tab ?? "events"} />
      {:else if route.name === "users"}
        <UsersPage tab={route.params.tab ?? "accounts"} />
      {:else if route.name === "notifications"}
        <NotificationsPage />
      {:else if route.name === "connections"}
        <FederationPage tab={route.params.tab ?? "overview"} />
      {:else if route.name === "settings"}
        <SettingsPage tab={route.params.tab ?? "general"} />
      {:else if route.name === "account"}
        <AccountPage />
      {/if}
    </main>
  </div>
{/if}

<StepUpDialog
  bind:open={pendingStepUp.open}
  onconfirmed={() => pendingStepUp.confirm()}
/>

<Toasts />
