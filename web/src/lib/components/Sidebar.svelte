<script lang="ts">
  import { t } from "$lib/i18n";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";

  interface Props {
    open: boolean;
    onnavigate: () => void;
  }

  let { open, onnavigate }: Props = $props();

  interface Entry {
    label: string;
    href: string;
    route: string;
    adminOnly?: boolean;
  }

  interface Group {
    label: string;
    entries: Entry[];
  }

  const groups: Group[] = [
    {
      label: t("nav.group.operation"),
      entries: [
        { label: t("nav.overview"), href: "/dashboard", route: "dashboard" },
        { label: t("terms.zones"), href: "/zones", route: "zones" },
        { label: t("nav.infrastructure"), href: "/infrastructure", route: "infrastructure", adminOnly: true },
      ],
    },
    {
      label: t("nav.group.logging"),
      entries: [{ label: t("nav.logs"), href: "/logs", route: "logs", adminOnly: true }],
    },
    {
      label: t("nav.group.administration"),
      entries: [
        { label: t("nav.users"), href: "/users", route: "users", adminOnly: true },
        { label: t("nav.notifications"), href: "/notifications", route: "notifications", adminOnly: true },
        { label: t("nav.connections"), href: "/connections/overview", route: "connections", adminOnly: true },
        { label: t("nav.settings"), href: "/settings", route: "settings", adminOnly: true },
      ],
    },
  ];

  // Detail pages also mark their area.
  const belongsTo: Record<string, string> = {
    zone: "zones",
    "zone-record": "zones",
    "record-search": "zones",
    templates: "zones",
    node: "infrastructure",
    cluster: "infrastructure",
  };

  let activeArea = $derived(belongsTo[router.current.name] ?? router.current.name);

  function visible(group: Group): Entry[] {
    return group.entries.filter((entry) => !entry.adminOnly || auth.isAdmin);
  }

  function go(href: string) {
    router.go(href);
    onnavigate();
  }

  let initials = $derived(
    (auth.user?.display_name || auth.user?.username || "?").slice(0, 2).toUpperCase());
</script>

<aside class="sidebar" class:open>
  <div class="brand">
    <img class="brand-mark" src="/logo-192.png" alt="" width="26" height="26" />
    <span class="brand-text">
      <span class="brand-name">{t("app.name")}</span>
      <span class="brand-instance">{auth.instance?.instance_name ?? ""}</span>
    </span>
  </div>

  <nav>
    {#each groups as group (group.label)}
      {@const entries = visible(group)}
      {#if entries.length > 0}
        <div class="nav-group">
          <div class="nav-label">{group.label}</div>
          {#each entries as entry (entry.href)}
            <button
              type="button"
              class="nav-item"
              class:active={activeArea === entry.route}
              onclick={() => go(entry.href)}
            >
              {entry.label}
            </button>
          {/each}
        </div>
      {/if}
    {/each}
  </nav>

  <div class="sidebar-foot">
    <button type="button" class="account-button" onclick={() => go("/account")}>
      <span class="avatar">{initials}</span>
      <span class="account-meta">
        <span class="account-name">{auth.user?.display_name || auth.user?.username}</span>
        <span class="account-role">{auth.isAdmin ? t("nav.role.system_admin") : (auth.hasGlobalZoneAccess ? t("zones.filter.all") : t("nav.role.zone_access"))}</span>
      </span>
    </button>
    <button type="button" class="btn ghost small block" onclick={() => auth.logout()}>{t("nav.sign_out")}</button>
    <div class="sidebar-version" data-testid="app-version">{t("app.name_version", { version: auth.instance?.version ?? "" })}</div>
  </div>
</aside>
