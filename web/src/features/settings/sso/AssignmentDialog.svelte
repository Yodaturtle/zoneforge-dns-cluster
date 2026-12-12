<script lang="ts">
  import { t } from "$lib/i18n";
  import { api } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import type { DirectoryEntry, LinkKind } from "$features/users/external-links";
  import {
    assignmentStatusLabel, kindName, shortPath,
    type Assignment, type ProviderType,
  } from "./sso-admin";

  interface GroupOption { id: string; name: string; system_admin: boolean; global_zone_access: boolean }

  interface Props {
    open: boolean;
    /** The assignment being edited; null creates a new one. */
    editing: Assignment | null;
    groups: GroupOption[];
    entries: DirectoryEntry[];
    provider: ProviderType;
    directoryActive: boolean;
    taken: Assignment[];
    onsaved: () => void;
  }

  let { open = $bindable(), editing, groups, entries, provider, directoryActive, taken, onsaved }: Props = $props();

  const MAX_HITS = 40;

  let manual = $state(false);
  let query = $state("");
  let listOpen = $state(false);
  let highlighted = $state(0);
  // The chosen directory entry.
  let chosen = $state<DirectoryEntry | null>(null);
  let manualKind = $state<LinkKind>("group");
  let manualValue = $state("");
  let manualId = $state("");
  let includeChildren = $state(true);
  let chosenGroups = $state<Set<string>>(new Set());
  let busy = $state(false);

  let kinds = $derived<LinkKind[]>(provider === "entra" ? ["group", "client_role"] : ["group", "role", "client_role"]);
  let flatGroups = $derived(provider === "entra");

  $effect(() => {
    if (!open) return;
    manual = !directoryActive && entries.length === 0;
    query = "";
    listOpen = false;
    chosen = null;
    manualKind = "group";
    manualValue = "";
    manualId = "";
    includeChildren = editing ? editing.include_children : true;
    chosenGroups = new Set(editing?.group_ids ?? []);
  });

  function key(kind: string, value: string, id: string): string {
    if (kind === "group") return id ? `group\u0000id\u0000${id.toLowerCase()}` : `group\u0000${value.toLowerCase()}`;
    return `${kind}\u0000${value}`;
  }

  let takenKeys = $derived(new Set(taken.map((row) => key(row.kind, row.value, row.external_id))));

  let hits = $derived.by(() => {
    const needle = query.trim().toLowerCase();
    return entries
      .filter((entry) => !takenKeys.has(key(entry.kind, entry.value, entry.id)) &&
        !takenKeys.has(key(entry.kind, entry.value, "")))
      .filter((entry) => needle === "" || entry.value.toLowerCase().includes(needle) ||
        kindName(entry.kind, provider).toLowerCase().includes(needle))
      .slice(0, MAX_HITS);
  });

  function choose(entry: DirectoryEntry) {
    chosen = entry;
    query = entry.value;
    listOpen = false;
  }

  function onKeydown(event: KeyboardEvent) {
    if (!listOpen && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
      listOpen = true;
      return;
    }
    if (!listOpen) return;
    if (event.key === "ArrowDown") { event.preventDefault(); highlighted = Math.min(highlighted + 1, hits.length - 1); }
    else if (event.key === "ArrowUp") { event.preventDefault(); highlighted = Math.max(highlighted - 1, 0); }
    else if (event.key === "Enter") { event.preventDefault(); if (hits[highlighted]) choose(hits[highlighted]); }
    else if (event.key === "Escape") { event.stopPropagation(); listOpen = false; }
  }

  function toggleGroup(id: string) {
    const next = new Set(chosenGroups);
    if (next.has(id)) next.delete(id); else next.add(id);
    chosenGroups = next;
  }

  let target = $derived.by(() => {
    if (editing) {
      return { kind: editing.kind, value: editing.value, external_id: editing.external_id, source: editing.source };
    }
    if (manual) {
      const value = manualValue.trim();
      const id = manualId.trim();
      if (flatGroups && manualKind === "group") {
        return id ? { kind: manualKind, value: value || id, external_id: id, source: "manual" } : null;
      }
      return value ? { kind: manualKind, value, external_id: "", source: "manual" } : null;
    }
    return chosen ? { kind: chosen.kind, value: chosen.value, external_id: chosen.id, source: chosen.id ? "directory" : "manual" } : null;
  });
  let isGroup = $derived(target?.kind === "group" || (manual && manualKind === "group"));
  let canSave = $derived(target !== null && (editing !== null || chosenGroups.size > 0));

  async function send(groupIds: string[]) {
    if (!target) return;
    busy = true;
    try {
      await api.put("/api/v1/sso/assignments", {
        ...target,
        include_children: target.kind === "group" && !flatGroups ? includeChildren : false,
        group_ids: groupIds,
        original: editing ? { kind: editing.kind, value: editing.value, external_id: editing.external_id } : undefined,
      });
      toasts.ok(groupIds.length ? t("sso.assignment.saved") : t("sso.assignment.removed"));
      open = false;
      onsaved();
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.assignment.save_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  title={editing ? t("sso.assignment.edit") : t("sso.assignment.add")}
  bind:open
  confirmLabel={t("common.action.save")}
  {busy}
  onconfirm={canSave ? () => send([...chosenGroups]) : undefined}
  oncancel={() => (open = false)}
>
  <div class="assign" data-testid="sso-assignment-dialog">
    {#if editing}
      <dl class="detail-list">
        <div><dt>{t("common.field.type")}</dt><dd>{kindName(editing.kind, provider)}</dd></div>
        <div><dt>{t("sso.field.name_or_path")}</dt><dd class="mono wrap">{editing.value}</dd></div>
        <div><dt>{t("common.field.status")}</dt><dd>{assignmentStatusLabel(editing.status)}</dd></div>
      </dl>
    {:else if !manual}
      <div class="assign-field">
        <label for="assignment-search">{t("sso.kind.group_or_role")}</label>
        <div class="combo">
          <input
            id="assignment-search"
            type="text"
            role="combobox"
            aria-expanded={listOpen}
            aria-controls="assignment-hits"
            aria-autocomplete="list"
            autocomplete="off"
            placeholder={t("common.search.placeholder_short")}
            bind:value={query}
            oninput={() => { chosen = null; listOpen = true; highlighted = 0; }}
            onfocus={() => (listOpen = true)}
            onblur={() => window.setTimeout(() => (listOpen = false), 150)}
            onkeydown={onKeydown}
            data-testid="sso-assignment-search"
          />
          {#if listOpen}
            <ul class="combo-list" id="assignment-hits" role="listbox">
              {#each hits as entry, index (entry.kind + "\u0000" + entry.id + "\u0000" + entry.value)}
                <li role="option" aria-selected={index === highlighted} class:active={index === highlighted}
                  onmousedown={(event) => { event.preventDefault(); choose(entry); }}
                  onmouseenter={() => (highlighted = index)} title={entry.value} data-testid="sso-assignment-hit">
                  <span class="badge plain">{kindName(entry.kind, provider)}</span>
                  <span class="combo-value">{shortPath(entry.value, 3)}</span>
                </li>
              {:else}
                <li class="combo-empty">{t("common.search.no_matches_short")}</li>
              {/each}
            </ul>
          {/if}
        </div>
      </div>
    {:else}
      <div class="assign-grid">
        <div class="assign-field">
          <label for="assignment-kind">{t("common.field.type")}</label>
          <select id="assignment-kind" bind:value={manualKind} data-testid="sso-assignment-kind">
            {#each kinds as kind (kind)}
              <option value={kind}>{kindName(kind, provider)}</option>
            {/each}
          </select>
        </div>
        {#if flatGroups && manualKind === "group"}
          <div class="assign-field">
            <label for="assignment-id">{t("sso.field.object_id")}</label>
            <input id="assignment-id" type="text" bind:value={manualId} autocomplete="off" />
          </div>
          <div class="assign-field assign-wide">
            <label for="assignment-value">{t("common.field.label")}</label>
            <input id="assignment-value" type="text" bind:value={manualValue} autocomplete="off" />
          </div>
        {:else}
          <div class="assign-field">
            <label for="assignment-value">{manualKind === "group" ? t("sso.field.path") : t("common.field.name")}</label>
            <input id="assignment-value" type="text" bind:value={manualValue} autocomplete="off"
              placeholder={manualKind === "group" ? t("example.group_path") : ""} data-testid="sso-assignment-value" />
          </div>
        {/if}
      </div>
    {/if}

    {#if !editing}
      <button type="button" class="linkish assign-switch" onclick={() => (manual = !manual)} data-testid="sso-assignment-manual">
        {manual ? t("sso.assignment.from_directory") : t("sso.assignment.manual")}
      </button>
    {/if}

    {#if isGroup && !flatGroups}
      <label class="checkbox">
        <input type="checkbox" bind:checked={includeChildren} />
        <span>{t("sso.include_subgroups")}</span>
      </label>
    {/if}

    <div class="assign-field">
      <span class="assign-label">{t("users.field.permissions")}</span>
      <div class="assign-groups">
        {#each groups as group (group.id)}
          <label class="checkbox">
            <input type="checkbox" checked={chosenGroups.has(group.id)} onchange={() => toggleGroup(group.id)} data-testid="sso-assignment-group" />
            <span>
              {group.name}
              <span class="muted">{[group.system_admin ? t("nav.system_administration") : "", group.global_zone_access ? t("sso.access.all_zones") : ""].filter(Boolean).join(" · ")}</span>
            </span>
          </label>
        {:else}
          <span class="muted">{t("sso.assignment.no_groups")}</span>
        {/each}
      </div>
    </div>

    {#if editing}
      <button type="button" class="btn danger assign-remove" disabled={busy} onclick={() => send([])} data-testid="sso-assignment-remove">{t("sso.assignment.remove")}</button>
    {/if}
  </div>
</Modal>

<style>
  .assign { display: grid; gap: .9rem; }
  .assign :global(.checkbox) { margin: 0; }
  .assign-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .9rem 1rem; }
  .assign-wide { grid-column: 1 / -1; }
  .assign-field { display: grid; gap: .3rem; min-width: 0; }
  .assign-field label, .assign-label { font-size: 12.5px; font-weight: 550; }
  .assign-field input, .assign-field select { width: 100%; }
  .assign-switch { justify-self: start; font-size: 12.5px; }
  .assign-groups { display: grid; gap: .3rem; padding: .6rem .8rem; border: 1px solid var(--border); border-radius: 8px; max-height: 14rem; overflow: auto; }
  .assign-remove { justify-self: start; }
  .wrap { overflow-wrap: anywhere; white-space: normal; }
  .combo { position: relative; }
  .combo-list { position: absolute; z-index: 20; left: 0; right: 0; top: calc(100% + 4px); margin: 0; padding: .25rem; list-style: none; max-height: 16rem; overflow: auto; background: var(--surface); border: 1px solid var(--border-strong); border-radius: 8px; box-shadow: 0 8px 24px rgb(0 0 0 / .18); }
  .combo-list li { display: flex; gap: .5rem; align-items: center; padding: .35rem .5rem; border-radius: 6px; font-size: 13px; cursor: pointer; border: 1px solid transparent; }
  .combo-list li.active { border-color: var(--accent); }
  .combo-value { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: var(--font-mono, monospace); font-size: 12.5px; }
  .combo-empty { color: var(--text-muted); cursor: default; }
  @media (max-width: 760px) { .assign-grid { grid-template-columns: 1fr; } }
</style>
