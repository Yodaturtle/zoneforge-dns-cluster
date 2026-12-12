<script lang="ts">
  import { t } from "$lib/i18n";
  import type { RecordSetTemplate, RecordTypeInfo, TemplateCatalog } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import LoadingState from "$lib/components/LoadingState.svelte";
  import EmptyState from "$lib/components/EmptyState.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { listTemplatesForZone } from "./templates.api";
  import { listRecordTypes, saveRecord } from "./zones.api";

  interface PreviewRecord {
    enabled: boolean;
    name: string;
    type: string;
    ttl: number;
    values: string;
  }

  interface Props {
    open: boolean;
    zoneId: string;
    zoneName: string;
    onapplied: () => void;
  }

  let { open = $bindable(), zoneId, zoneName, onapplied }: Props = $props();

  let loading = $state(false);
  let busy = $state(false);
  let step = $state<"select" | "preview">("select");
  let catalog = $state<TemplateCatalog>({ values: [], sets: [] });
  let types = $state<RecordTypeInfo[]>([]);
  let selectedID = $state("");
  let variables = $state<Record<string, string>>({});
  let preview = $state<PreviewRecord[]>([]);
  let error = $state("");

  let selectedSet = $derived(catalog.sets.find((entry) => entry.id === selectedID) ?? null);
  let customVariables = $derived((selectedSet?.variables ?? []).filter((name) => name !== "zone"));

  $effect(() => {
    if (!open) return;
    step = "select";
    selectedID = "";
    variables = {};
    preview = [];
    error = "";
    void load();
  });

  async function load() {
    loading = true;
    try {
      const [templateCatalog, typeList] = await Promise.all([
        listTemplatesForZone(zoneId),
        listRecordTypes(),
      ]);
      catalog = templateCatalog;
      types = typeList;
      if (catalog.sets.length === 1) selectSet(catalog.sets[0].id);
    } catch (loadError) {
      error = loadError instanceof Error ? loadError.message : t("templates.error.sets_load_failed");
    } finally {
      loading = false;
    }
  }

  function selectSet(id: string) {
    selectedID = id;
    const next = catalog.sets.find((entry) => entry.id === id);
    const values: Record<string, string> = {};
    for (const name of next?.variables ?? []) {
      if (name !== "zone") values[name] = "";
    }
    variables = values;
    error = "";
  }

  function updateVariable(name: string, value: string) {
    variables = { ...variables, [name]: value };
  }

  function resolve(value: string): string {
    let result = value.replaceAll("{{zone}}", zoneName);
    for (const [name, replacement] of Object.entries(variables)) {
      result = result.replaceAll(`{{${name}}}`, replacement);
    }
    return result;
  }

  function buildPreview(set: RecordSetTemplate): PreviewRecord[] {
    return set.items.map((entry) => ({
      enabled: entry.enabled,
      name: resolve(entry.name),
      type: entry.type,
      ttl: entry.ttl,
      values: entry.values.map(resolve).join("\n"),
    }));
  }

  function updatePreview(index: number, patch: Partial<PreviewRecord>) {
    preview = preview.map((entry, current) => current === index ? { ...entry, ...patch } : entry);
  }

  function removePreview(index: number) {
    preview = preview.filter((_, current) => current !== index);
  }

  function next() {
    if (!selectedSet) {
      error = t("templates.insert.select_first");
      return;
    }
    const missing = customVariables.find((name) => !variables[name]?.trim());
    if (missing) {
      error = t("templates.insert.variable_missing", { name: missing });
      return;
    }
    preview = buildPreview(selectedSet);
    step = "preview";
    error = "";
  }

  async function apply() {
    const enabled = preview.filter((entry) => entry.enabled);
    if (enabled.length === 0) {
      error = t("templates.insert.select_records");
      return;
    }

    busy = true;
    error = "";
    let written = 0;
    try {
      for (const entry of enabled) {
        const contents = entry.values.split(/\r?\n/).filter((value) => value !== "");
        if (contents.length === 0) throw new Error(t("templates.insert.value_required", { name: entry.name, type: entry.type }));
        await saveRecord(zoneId, {
          name: entry.name.trim() || "@",
          type: entry.type,
          ttl: Number(entry.ttl) || 300,
          contents,
          ...(entry.type.trim().toUpperCase() === "TXT" ? { append: true } : {}),
        });
        written += 1;
      }
      open = false;
      toasts.ok(t("templates.insert.done", { count: written }));
      onapplied();
    } catch (applyError) {
      const detail = applyError instanceof Error ? applyError.message : t("templates.insert.failed");
      error = written > 0
        ? t("templates.insert.partial", { count: written, detail })
        : detail;
    } finally {
      busy = false;
    }
  }

  function advance() {
    if (step === "select") {
      next();
      return;
    }
    void apply();
  }

  function cancel() {
    if (busy) return;
    if (step === "preview") {
      step = "select";
      error = "";
      return;
    }
    open = false;
  }
</script>

<Modal
  bind:open
  title={step === "select" ? t("records.action.insert_template") : t("templates.insert.preview_title", { name: selectedSet?.name ?? t("templates.insert.fallback_name") })}
  confirmLabel={step === "select" ? t("common.action.next") : t("common.action.apply")}
  cancelLabel={step === "preview" ? t("common.action.back") : t("common.action.cancel")}
  wide
  {busy}
  onconfirm={advance}
  oncancel={cancel}
>
  {#if loading}
    <LoadingState what={t("templates.record_sets_long")} rows={4} />
  {:else if error && catalog.sets.length === 0}
    <div class="message error">{error}</div>
  {:else if catalog.sets.length === 0}
    <EmptyState title={t("templates.insert.none")} description={t("templates.insert.none_hint")} />
  {:else if step === "select"}
    {#if catalog.remote_error}
      <div class="message warn">{t("templates.remote_unreachable")}</div>
    {/if}

    <label class="template-field">
      <span>{t("templates.field.template")}</span>
      <select value={selectedID} onchange={(event) => selectSet(event.currentTarget.value)}>
        <option value="">{t("templates.insert.choose")}</option>
        {#each catalog.sets as entry (entry.id + entry.source)}
          <option value={entry.id}>{entry.name}{entry.read_only ? ` · ${entry.source}` : ""}</option>
        {/each}
      </select>
    </label>

    {#if selectedSet}
      {#if selectedSet.description}
        <p class="section-hint">{selectedSet.description}</p>
      {/if}
      <div class="template-summary">
        <strong>{selectedSet.items.length} {selectedSet.items.length === 1 ? t("terms.rrset") : t("terms.rrsets")}</strong>
        <span>{selectedSet.read_only ? t("templates.insert.read_only_from", { source: selectedSet.source }) : t("templates.local")}</span>
      </div>

      {#if customVariables.length > 0}
        <div class="variable-grid">
          {#each customVariables as name (name)}
            <label class="template-field">
              <span class="mono">&#123;&#123;{name}&#125;&#125;</span>
              <input
                type="text"
                value={variables[name] ?? ""}
                autocomplete="off"
                oninput={(event) => updateVariable(name, event.currentTarget.value)}
              />
            </label>
          {/each}
        </div>
      {/if}
      {#if selectedSet.variables.includes("zone")}
        <p class="section-hint">{t("templates.insert.zone_variable", { variable: "{{zone}}", zone: zoneName })}</p>
      {/if}
    {/if}

    {#if error}<div class="message error">{error}</div>{/if}
  {:else}
    <p class="section-hint">{t("templates.insert.adjust_hint")}</p>
    <div class="preview-list">
      {#each preview as entry, index (`${index}-${entry.name}-${entry.type}`)}
        <div class="preview-record" class:disabled={!entry.enabled}>
          <label class="preview-toggle">
            <input type="checkbox" checked={entry.enabled} onchange={(event) => updatePreview(index, { enabled: event.currentTarget.checked })} />
            <span>{t("common.action.apply")}</span>
          </label>
          <div class="preview-fields">
            <label><span>{t("common.field.name")}</span><input type="text" value={entry.name} oninput={(event) => updatePreview(index, { name: event.currentTarget.value })} /></label>
            <label><span>{t("common.field.type")}</span><select value={entry.type} onchange={(event) => updatePreview(index, { type: event.currentTarget.value })}>{#each types as option (option.name)}<option value={option.name}>{option.name}</option>{/each}</select></label>
            <label><span>{t("terms.ttl")}</span><input type="number" min="1" value={entry.ttl} oninput={(event) => updatePreview(index, { ttl: Number(event.currentTarget.value) || 300 })} /></label>
            <button type="button" class="btn ghost small remove" aria-label={t("records.action.remove_numbered", { number: index + 1 })} onclick={() => removePreview(index)}>×</button>
          </div>
          <label class="values-field"><span>{t("common.field.values")} <small>{t("common.field.one_value_per_line")}</small></span><textarea rows="3" value={entry.values} oninput={(event) => updatePreview(index, { values: event.currentTarget.value })}></textarea></label>
        </div>
      {/each}
    </div>
    {#if error}<div class="message error">{error}</div>{/if}
  {/if}
</Modal>

<style>
  .template-field { display: grid; gap: .35rem; color: var(--text-muted); font-size: .82rem; }
  .template-field select, .template-field input { color: var(--text); }
  .template-summary { display: flex; justify-content: space-between; gap: 1rem; margin: .8rem 0; color: var(--text-muted); }
  .template-summary strong { color: var(--text); }
  .variable-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .75rem; margin-top: .8rem; }
  .preview-list { display: grid; gap: .8rem; max-height: 30rem; overflow: auto; padding-right: .2rem; }
  .preview-record { border: 1px solid var(--border); border-radius: .65rem; padding: .75rem; background: var(--surface); }
  .preview-record.disabled { opacity: .6; }
  .preview-toggle { display: inline-flex; align-items: center; gap: .45rem; margin-bottom: .55rem; font-size: .82rem; }
  .preview-fields { display: grid; grid-template-columns: minmax(10rem, 1fr) 8rem 7rem auto; gap: .6rem; align-items: end; }
  .preview-fields label, .values-field { display: grid; gap: .3rem; color: var(--text-muted); font-size: .82rem; }
  .preview-fields input, .preview-fields select, .values-field textarea { color: var(--text); }
  .values-field { margin-top: .6rem; }
  .values-field small { font-weight: 400; }
  .remove { align-self: end; }
  @media (max-width: 760px) {
    .variable-grid, .preview-fields { grid-template-columns: 1fr; }
    .template-summary { flex-direction: column; gap: .25rem; }
    .remove { justify-self: start; }
  }
</style>
