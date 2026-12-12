<script lang="ts">
  import { t } from "$lib/i18n";
  import Tabs from "$lib/components/Tabs.svelte";
  import { auth } from "$lib/auth/auth.store.svelte";
  import { router } from "$lib/navigation/router.svelte";

  interface Props {
    active: "zones" | "records" | "templates";
  }

  let { active }: Props = $props();

  let tabs = $derived([
    { id: "zones", label: t("terms.zones") },
    { id: "records", label: t("nav.record_search") },
    ...(auth.isAdmin ? [{ id: "templates", label: t("nav.templates") }] : []),
  ]);

  function select(id: string) {
    const paths: Record<string, string> = {
      zones: "/zones",
      records: "/zones/records",
      templates: "/zones/templates",
    };
    router.go(paths[id] ?? "/zones");
  }
</script>

<Tabs {tabs} {active} onselect={select} />
