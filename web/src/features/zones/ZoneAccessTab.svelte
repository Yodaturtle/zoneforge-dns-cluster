<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import type { Zone } from "$lib/api/types";
  import { api } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";

  import StatusBadge from "$lib/components/StatusBadge.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import Field from "$lib/components/Field.svelte";

  import { grantZoneAccess, listZoneACL, revokeZoneAccess, type ACLEntry } from "./zones.api";

  interface Props { zone: Zone; }
  let { zone }: Props = $props();

  interface Subject { id: string; name: string; }

  let entries = $state<ACLEntry[]>([]);
  const entrySort = new TableSort<ACLEntry>({
    who: (entry) => entry.subject_name,
    kind: (entry) => entry.subject_type,
  }, "who");
  let users = $state<Subject[]>([]);
  let groups = $state<Subject[]>([]);
  let loading = $state(true);
  let busy = $state(false);

  let subjectType = $state<"user" | "group">("user");
  let subjectId = $state("");

  async function load() {
    loading = true;
    try {
      entries = await listZoneACL(zone.id);

      const [userList, groupList] = await Promise.all([
        api.get<{ users: { id: string; username: string }[] }>("/api/v1/users"),
        api.get<{ groups: { id: string; name: string }[] }>("/api/v1/groups"),
      ]);

      users = (userList.users ?? []).map((u) => ({ id: u.id, name: u.username }));
      groups = (groupList.groups ?? []).map((g) => ({ id: g.id, name: g.name }));

      if (!subjectId && users.length > 0) subjectId = users[0].id;
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("zone_access.error.load_failed"));
    } finally {
      loading = false;
    }
  }

  $effect(() => { void zone.id; void load(); });

  let candidates = $derived(subjectType === "user" ? users : groups);

  $effect(() => {
    if (candidates.length > 0 && !candidates.some((c) => c.id === subjectId)) {
      subjectId = candidates[0].id;
    }
  });

  async function grant() {
    if (!subjectId) return;

    busy = true;
    try {
      await grantZoneAccess(zone.id, { subject_type: subjectType, subject_id: subjectId, access: "manage" });
      toasts.ok(t("zone_access.message.granted"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("zone_access.error.grant_failed"));
    } finally {
      busy = false;
    }
  }

  async function revoke(entry: ACLEntry) {
    try {
      await revokeZoneAccess(zone.id, entry.id);
      toasts.ok(t("zone_access.message.revoked"));
      await load();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("zone_access.error.revoke_failed"));
    }
  }
</script>

<p class="section-hint">
  {t("zone_access.explanation")}
</p>

{#if loading}
  <LoadingState what={t("users.field.permissions")} rows={3} />
{:else}
  {#if entries.length === 0}
    <EmptyState
      title={t("zone_access.empty")}
      description={t("zone_access.empty_hint")}
    />
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <SortHeader sort={entrySort} key="who" label={t("audit.field.who")} />
            <SortHeader sort={entrySort} key="kind" label={t("common.field.kind")} />
            <th>{t("zone_access.field.access")}</th>
            <th class="right"></th>
          </tr>
        </thead>
        <tbody>
          {#each entrySort.apply(entries) as entry (entry.id)}
            <tr>
              <td class="cell-primary">{entry.subject_name}</td>
              <td class="cell-sub">{entry.subject_type === "user" ? t("nav.users") : t("users.field.group")}</td>
              <td>
                <StatusBadge label={t("common.action.manage")} tone="neutral" plain />
              </td>
              <td class="right">
                <button type="button" class="btn danger small" onclick={() => revoke(entry)}>
                  {t("zone_access.action.revoke")}
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <section class="section">
    <div class="section-head"><h2>{t("zone_access.action.grant_title")}</h2></div>
    <div class="card">
      <Field label={t("common.field.kind")}>
        <select bind:value={subjectType}>
          <option value="user">{t("nav.users")}</option>
          <option value="group">{t("users.field.group")}</option>
        </select>
      </Field>

      <Field label={subjectType === "user" ? t("nav.users") : t("users.field.group")}>
        <select bind:value={subjectId}>
          {#each candidates as candidate (candidate.id)}
            <option value={candidate.id}>{candidate.name}</option>
          {/each}
        </select>
      </Field>

      <button type="button" class="btn primary" disabled={busy || !subjectId} onclick={grant}>
        {t("zone_access.action.grant")}
      </button>
    </div>
  </section>
{/if}
