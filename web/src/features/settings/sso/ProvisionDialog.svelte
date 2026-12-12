<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import { api, withStepUp } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import SearchField from "$lib/components/SearchField.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import {
    kindName, provisionStatus, shortPath,
    type Assignment, type ProviderType, type ProvisionPerson,
  } from "./sso-admin";

  interface Props {
    open: boolean;
    provider: ProviderType;
  }

  let { open = $bindable(), provider }: Props = $props();

  interface LinkChoice { id: string; kind: Assignment["kind"]; value: string; group: string }
  type SortKey = "username" | "display_name" | "email" | "status";

  let step = $state<"source" | "preview">("source");
  let source = $state<"all" | "chosen">("all");
  let links = $state<LinkChoice[]>([]);
  let chosenLinks = $state<Set<string>>(new Set());
  let people = $state<ProvisionPerson[]>([]);
  let selected = $state<Set<string>>(new Set());
  let filter = $state("");
  let loading = $state(false);
  let busy = $state(false);

  async function loadLinks() {
    step = "source";
    source = "all";
    chosenLinks = new Set();
    people = [];
    try {
      const result = await api.get<{ groups: { id: string; name: string; external_links: (Assignment & { id: string })[] }[] }>("/api/v1/groups");
      links = (result.groups ?? []).flatMap((group) => (group.external_links ?? [])
        .filter((link) => !link.missing)
        .map((link) => ({ id: link.id, kind: link.kind, value: link.value, group: group.name })));
    } catch {
      links = [];
    }
  }

  $effect(() => { if (open) void loadLinks(); });

  function request() {
    return { links: source === "chosen" ? [...chosenLinks] : [] };
  }

  async function preview() {
    loading = true;
    step = "preview";
    try {
      const result = await api.post<{ people: ProvisionPerson[] }>("/api/v1/sso/provision/preview", request());
      people = result.people ?? [];
      selected = new Set(people.filter((person) => person.status !== "exists").map((person) => person.subject));
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.provision.members_failed"));
      step = "source";
    } finally {
      loading = false;
    }
  }

  const rowSort = new TableSort<ProvisionPerson>({
    username: (row) => row.username,
    display_name: (row) => row.display_name,
    email: (row) => row.email,
    status: (row) => row.status,
  }, "username");

  let visible = $derived.by(() => {
    const needle = filter.trim().toLowerCase();
    const rows = people.filter((person) => needle === "" ||
      [person.username, person.display_name, person.email].some((value) => value.toLowerCase().includes(needle)));
    return rowSort.apply(rows);
  });
  let selectable = $derived(visible.filter((person) => person.status !== "exists"));
  let allSelected = $derived(selectable.length > 0 && selectable.every((person) => selected.has(person.subject)));


  function toggle(person: ProvisionPerson) {
    if (person.status === "exists") return;
    const next = new Set(selected);
    if (next.has(person.subject)) next.delete(person.subject); else next.add(person.subject);
    selected = next;
  }

  function toggleLink(id: string) {
    const next = new Set(chosenLinks);
    if (next.has(id)) next.delete(id); else next.add(id);
    chosenLinks = next;
  }

  async function execute() {
    busy = true;
    try {
      const result = await withStepUp(() => api.post<{ result: { created: string[]; linked: string[] } }>(
        "/api/v1/sso/provision", { ...request(), subjects: [...selected] }));
      const created = result.result.created.length;
      const linked = result.result.linked.length;
      toasts.ok(t("sso.provision.result", { created, linked }));
      open = false;
    } catch (error) {
      toasts.error(error instanceof Error ? error.message : t("sso.provision.failed"));
    } finally {
      busy = false;
    }
  }

  const columns: [SortKey, string][] = [
    ["display_name", t("common.field.name")], ["username", t("users.field.username")], ["email", t("common.field.email")], ["status", t("common.field.status")],
  ];
</script>

<Modal
  title={t("sso.provision.title")}
  bind:open
  wide
  confirmLabel={step === "source" ? t("common.field.preview") : t("sso.provision.create_count", { count: selected.size })}
  busy={busy || loading}
  onconfirm={step === "source" ? preview : (selected.size > 0 ? execute : undefined)}
  oncancel={() => { if (step === "preview" && !busy) step = "source"; else open = false; }}
  cancelLabel={step === "preview" ? t("common.action.back") : t("common.action.cancel")}
>
  <div class="provision" data-testid="sso-provision-dialog">
    {#if step === "source"}
      <div class="setting-label">{t("common.field.source")}</div>
      <label class="checkbox">
        <input type="radio" name="provision-source" value="all" bind:group={source} />
        <span>{t("sso.provision.all_members")}</span>
      </label>
      <label class="checkbox">
        <input type="radio" name="provision-source" value="chosen" bind:group={source} />
        <span>{t("sso.provision.selected")}</span>
      </label>
      {#if source === "chosen"}
        <div class="provision-links">
          {#each links as link (link.id)}
            <label class="checkbox">
              <input type="checkbox" checked={chosenLinks.has(link.id)} onchange={() => toggleLink(link.id)} />
              <span><span class="badge plain">{kindName(link.kind, provider)}</span> <span title={link.value}>{shortPath(link.value)}</span> <span class="muted">→ {link.group}</span></span>
            </label>
          {:else}
            <span class="muted">{t("sso.provision.no_assignments")}</span>
          {/each}
        </div>
      {/if}
    {:else if loading}
      <LoadingState what={t("users.field.members")} rows={4} />
    {:else if people.length === 0}
      <p class="muted">{t("sso.provision.no_members")}</p>
    {:else}
      <SearchField bind:value={filter} count={t("common.count_of", { shown: visible.length, total: people.length })} />
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th class="pick"><input type="checkbox" checked={allSelected} aria-label={t("common.action.select_all")}
                onchange={() => (selected = allSelected ? new Set() : new Set(selectable.map((person) => person.subject)))} /></th>
              {#each columns as [key, label] (key)}
                <SortHeader sort={rowSort} {key} {label} />
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each visible as person (person.subject)}
              <tr class:clickable={person.status !== "exists"} onclick={() => toggle(person)}>
                <td class="pick"><input type="checkbox" checked={selected.has(person.subject)} disabled={person.status === "exists"}
                  onclick={(event) => event.stopPropagation()} onchange={() => toggle(person)} aria-label={t("common.action.select_named", { name: person.username })} /></td>
                <td><span class="cut" title={person.display_name}>{person.display_name || "–"}</span></td>
                <td><span class="cut mono" title={person.username}>{person.username}</span></td>
                <td><span class="cut" title={person.email}>{person.email || "–"}</span></td>
                <td><span class="badge plain" class:ok={person.status === "new"} class:warn={person.status === "link"}>{provisionStatus(person.status)}</span></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</Modal>

<style>
  .provision { display: grid; gap: .7rem; }
  .provision :global(.checkbox) { margin: 0; }
  .provision-links { display: grid; gap: .3rem; padding: .6rem .8rem; border: 1px solid var(--border); border-radius: 8px; max-height: 16rem; overflow: auto; }
  .pick { width: 2.2rem; }
  .clickable { cursor: pointer; }
  .cut { display: block; max-width: 15rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
