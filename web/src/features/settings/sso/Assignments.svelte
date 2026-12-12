<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import type { Directory, DirectoryEntry } from "$features/users/external-links";
  import AssignmentDialog from "./AssignmentDialog.svelte";
  import {
    assignmentStatusLabel, assignmentStatusTone, kindName, shortPath,
    type Assignment, type SsoConfig,
  } from "./sso-admin";

  interface Props {
    config: SsoConfig;
    directoryActive: boolean;
    /** Counts up when the directory may have changed. */
    version: number;
    onpolicy: (value: string) => Promise<boolean>;
  }

  let { config, directoryActive, version, onpolicy }: Props = $props();

  interface GroupOption { id: string; name: string; system_admin: boolean; global_zone_access: boolean }
  type SortKey = "kind" | "value" | "groups" | "status";

  let assignments = $state<Assignment[]>([]);
  let groups = $state<GroupOption[]>([]);
  let entries = $state<DirectoryEntry[]>([]);
  let filter = $state("");
  let dialogOpen = $state(false);
  let editing = $state<Assignment | null>(null);
  let savingPolicy = $state(false);

  async function load() {
    try {
      const [list, groupList, directory] = await Promise.all([
        api.get<{ assignments: Assignment[] }>("/api/v1/sso/assignments"),
        api.get<{ groups: GroupOption[] }>("/api/v1/groups"),
        api.get<Directory>("/api/v1/sso/directory").catch(() => null),
      ]);
      assignments = list.assignments ?? [];
      groups = (groupList.groups ?? []).map(({ id, name, system_admin, global_zone_access }) =>
        ({ id, name, system_admin, global_zone_access }));
      entries = directory?.entries ?? [];
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.assignment.load_failed"));
    }
  }

  $effect(() => {
    void version;
    void load();
  });

  const assignmentSort = new TableSort<Assignment>({
    kind: (row) => kindName(row.kind, config.provider),
    value: (row) => row.value,
    groups: (row) => row.groups.join(", "),
    status: (row) => assignmentStatusLabel(row.status),
  }, "value");

  let visible = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    const rows = assignments.filter((row) => needle === "" ||
      row.value.toLowerCase().includes(needle) ||
      row.groups.some((group) => group.toLowerCase().includes(needle)) ||
      kindName(row.kind, config.provider).toLowerCase().includes(needle));
    return assignmentSort.apply(rows);
  });

  function open(row: Assignment | null) {
    editing = row;
    dialogOpen = true;
  }

  async function togglePolicy(checked: boolean) {
    savingPolicy = true;
    await onpolicy(checked ? "any_account" : "mapped_groups");
    savingPolicy = false;
  }

  const columns: [SortKey, string][] = [
    ["kind", t("common.field.type")], ["value", t("sso.field.name_or_path")], ["groups", t("users.field.permissions")], ["status", t("common.field.status")],
  ];
</script>

<section class="section" data-testid="sso-assignments">
  <div class="section-head"><div><h2>{t("users.field.permissions")}</h2></div></div>
  <div class="card assignments">
    {#if config.access_policy !== "any_account" && assignments.length === 0}
      <p class="message warn">{t("sso.assignment.none_hint")}</p>
    {/if}

    <div class="assignments-tools">
      <SearchField bind:value={filter} count={t("common.count_of", { shown: visible.length, total: assignments.length })} />
      <button type="button" class="btn primary" onclick={() => open(null)} data-testid="sso-assignment-add">{t("sso.assignment.add")}</button>
    </div>

    {#if assignments.length > 0}
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              {#each columns as [key, label] (key)}
                <SortHeader sort={assignmentSort} {key} {label} />
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each visible as row (row.kind + "\u0000" + row.external_id + "\u0000" + row.value)}
              <tr class="clickable" onclick={() => open(row)} data-testid="sso-assignment-row">
                <td><span class="badge plain">{kindName(row.kind, config.provider)}</span></td>
                <td>
                  <span class="cut mono" title={row.value}>{shortPath(row.value, 3)}</span>
                  {#if row.kind === "group" && row.include_children}<span class="muted small">{t("sso.assignment.with_subgroups")}</span>{/if}
                </td>
                <td><span class="cut" title={row.groups.join(", ")}>{row.groups.join(", ")}</span></td>
                <td><span class="badge {assignmentStatusTone(row.status)}">{assignmentStatusLabel(row.status)}</span></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <label class="checkbox">
      <input type="checkbox" checked={config.access_policy === "any_account"} disabled={savingPolicy}
        onchange={(event) => togglePolicy(event.currentTarget.checked)} data-testid="sso-any-account" />
      <span>{t("sso.assignment.all_users")}</span>
    </label>
  </div>
</section>

<AssignmentDialog
  bind:open={dialogOpen}
  {editing}
  {groups}
  {entries}
  provider={config.provider}
  {directoryActive}
  taken={assignments}
  onsaved={load}
/>

<style>
  .assignments { display: grid; gap: .9rem; }
  .assignments :global(.message), .assignments :global(.checkbox) { margin: 0; }
  .assignments-tools { display: flex; gap: .75rem; align-items: center; justify-content: space-between; flex-wrap: wrap; }
  .clickable { cursor: pointer; }
  .cut { display: block; max-width: 26rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .small { font-size: 11.5px; display: block; }
</style>
