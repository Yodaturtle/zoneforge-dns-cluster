<script lang="ts">
  import SortHeader from "$lib/components/SortHeader.svelte";
  import { TableSort } from "$lib/table/sort.svelte";
  import { t } from "$lib/i18n";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import { ApiError } from "$lib/api/client";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { importZoneFile, type ImportDiffAction, type ImportPreview } from "./zones.api";

  interface Props {
    open: boolean;
    zoneId: string;
    zoneName: string;
    onimported: () => void;
  }

  type ImportState = "idle" | "reading" | "loaded" | "previewing" | "ready" | "applying" | "failed";

  const maxFileBytes = 8 * 1024 * 1024;

  let { open = $bindable(), zoneId, zoneName, onimported }: Props = $props();

  let content = $state("");
  let replaceAll = $state(false);
  let preview = $state<ImportPreview | null>(null);
  type DiffItem = ImportPreview["diff"][number];
  const diffSort = new TableSort<DiffItem>({
    action: (item) => ({ added: 0, changed: 1, removed: 2, unchanged: 3 } as Record<string, number>)[item.action] ?? 4,
    name: (item) => item.name,
    type: (item) => item.type,
    ttl: (item) => item.ttl,
    content: (item) => item.contents.join(" | "),
  });
  let selectedFileName = $state("");
  let selectedFileSize = $state(0);
  let importState = $state<ImportState>("idle");
  let operationError = $state("");
  let staleNotice = $state("");
  let inputRevision = $state(0);
  let previewRevision = $state(-1);

  let busy = $derived(importState === "reading" || importState === "previewing" || importState === "applying");
  let hasContent = $derived(content.trim().length > 0);
  let contentLines = $derived(countLines(content));
  let inputTooLarge = $derived(selectedFileSize > maxFileBytes);
  let previewCurrent = $derived(Boolean(preview && previewRevision === inputRevision));
  let canPreview = $derived(hasContent && !busy && !inputTooLarge);
  let canApply = $derived(Boolean(
    preview &&
    previewCurrent &&
    preview.can_apply &&
    preview.preview_token &&
    !busy,
  ));
  let destructive = $derived(Boolean(canApply && preview && preview.counts.delete > 0));

  $effect(() => {
    if (!open) return;
    content = "";
    replaceAll = false;
    preview = null;
    selectedFileName = "";
    selectedFileSize = 0;
    importState = "idle";
    operationError = "";
    staleNotice = "";
    inputRevision = 0;
    previewRevision = -1;
  });

  function invalidatePreview(reason = "") {
    if (preview) staleNotice = reason || t("import.error.input_changed");
    inputRevision += 1;
    preview = null;
    previewRevision = -1;
    operationError = "";
    if (importState !== "reading") importState = hasContent ? "loaded" : "idle";
  }

  function updateContent(value: string) {
    content = value;
    selectedFileName = "";
    selectedFileSize = new TextEncoder().encode(value).byteLength;
    invalidatePreview(t("import.error.content_changed"));
    if (selectedFileSize > maxFileBytes) {
      importState = "failed";
      operationError = t("import.error.pasted_too_large");
    }
  }

  function updateReplaceAll(value: boolean) {
    replaceAll = value;
    invalidatePreview(t("import.error.option_changed"));
  }

  async function loadFile(file?: File) {
    if (!file) return;
    content = "";
    selectedFileName = file.name;
    selectedFileSize = file.size;
    inputRevision += 1;
    operationError = "";
    staleNotice = "";
    preview = null;
    previewRevision = -1;

    if (file.size > maxFileBytes) {
      importState = "failed";
      operationError = t("import.error.file_too_large");
      return;
    }

    importState = "reading";
    try {
      const text = await file.text();
      if (!text.trim()) {
        throw new Error(t("import.error.file_empty"));
      }
      content = text;
      importState = "loaded";
    } catch (error) {
      importState = "failed";
      operationError = error instanceof Error ? error.message : t("import.error.file_unreadable");
    }
  }

  async function handleFileChange(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    try {
      await loadFile(file);
    } finally {
      input.value = "";
    }
  }

  async function handleDrop(event: DragEvent) {
    event.preventDefault();
    if (busy) return;
    await loadFile(event.dataTransfer?.files?.[0]);
  }

  async function runPreview() {
    if (inputTooLarge) {
      operationError = t("import.error.import_too_large");
      importState = "failed";
      toasts.error(operationError);
      return;
    }
    if (!content.trim()) {
      operationError = t("import.error.nothing_selected");
      toasts.error(operationError);
      return;
    }

    const revision = inputRevision;
    importState = "previewing";
    operationError = "";
    staleNotice = "";
    preview = null;
    previewRevision = -1;

    try {
      const result = await importZoneFile(zoneId, content, false, replaceAll);
      if (revision !== inputRevision) return;
      preview = result;
      previewRevision = revision;
      importState = "ready";
    } catch (error) {
      if (revision !== inputRevision) return;
      importState = "failed";
      operationError = describeImportError(error, t("import.error.preview_failed"));
      toasts.error(operationError);
    }
  }

  async function apply() {
    if (!preview || !canApply) {
      operationError = preview?.blocking_reasons?.[0]
        ?? t("import.error.preview_stale");
      return;
    }

    importState = "applying";
    operationError = "";
    try {
      const result = await importZoneFile(zoneId, content, true, replaceAll, preview.preview_token);
      toasts.ok(result.note ?? t("import.message.done"));
      open = false;
      onimported();
    } catch (error) {
      importState = "failed";
      operationError = describeImportError(error, t("import.error.failed"));
      toasts.error(operationError);
    }
  }

  function describeImportError(error: unknown, fallback: string): string {
    if (error instanceof ApiError) {
      const details = [t("import.error.code", { code: error.code })];
      if (error.requestId) details.push(t("import.error.request_id", { id: error.requestId }));
      return `${error.message} (${details.join(" · ")})`;
    }
    return error instanceof Error ? error.message : fallback;
  }

  function actionLabel(action: ImportDiffAction): string {
    switch (action) {
      case "create": return t("common.state.new");
      case "update": return t("common.action.change");
      case "unchanged": return t("common.state.unchanged_short");
      case "delete": return t("common.action.delete");
      case "write": return t("import.action.write");
    }
  }

  function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  }

  function countLines(value: string): number {
    if (!value) return 0;
    return value.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n").length;
  }

  function footerStatus(): string {
    if (importState === "reading") return t("import.state.reading");
    if (importState === "previewing") return t("import.state.parsing");
    if (importState === "applying") return t("import.state.applying");
    if (operationError) return t("import.state.last_failed");
    if (!hasContent) return t("import.state.no_file");
    if (previewCurrent && preview?.can_apply) return t("import.state.ready");
    if (previewCurrent && preview?.blocking_reasons?.length) return preview.blocking_reasons[0];
    if (staleNotice) return staleNotice;
    return t("import.state.loaded");
  }
</script>

<Modal
  bind:open
  title={t("import.title", { zone: zoneName })}
  wide
  oncancel={() => (open = false)}
>
  <div class="import-intro">
    <strong>{t("import.subtitle")}</strong>
    <span>{t("import.explanation")}</span>
  </div>

  <div class="import-steps" aria-label={t("import.status")}>
    <div class:done={hasContent} class:active={importState === "reading"} class="import-step">
      <span class="step-number">1</span><span><strong>{t("import.step.file")}</strong><small>{hasContent ? t("import.step.loaded") : t("import.step.select")}</small></span>
    </div>
    <div class:done={previewCurrent} class:active={importState === "previewing"} class="import-step">
      <span class="step-number">2</span><span><strong>{t("common.field.preview")}</strong><small>{previewCurrent ? t("import.step.checked") : t("import.step.analyse")}</small></span>
    </div>
    <div class:active={importState === "applying" || canApply} class="import-step">
      <span class="step-number">3</span><span><strong>{t("import.step.apply")}</strong><small>{importState === "applying" ? t("import.step.running") : canApply ? t("import.step.ready") : t("import.step.locked")}</small></span>
    </div>
  </div>

  <label
    class="drop-zone"
    class:busy
    ondragover={(event) => event.preventDefault()}
    ondrop={handleDrop}
  >
    <input
      class="file-input"
      type="file"
      accept=".zone,.txt,.bind,.dns,.json,.yaml,.yml,text/plain,application/json,application/yaml,text/yaml"
      disabled={busy}
      onchange={handleFileChange}
    />
    <span class="drop-title">{t("import.drop")}</span>
    <span class="drop-hint">{t("import.formats_short")}</span>
    {#if selectedFileName}
      <span class="selected-file"><strong>{selectedFileName}</strong> {t("import.file_info", { size: formatBytes(selectedFileSize), lines: contentLines })}</span>
    {:else if hasContent}
      <span class="selected-file"><strong>{t("import.pasted_content")}</strong> {t("import.file_info", { size: formatBytes(selectedFileSize), lines: contentLines })}</span>
    {/if}
  </label>

  <details class="compatibility-help">
    <summary>{t("import.formats.title")}</summary>
    <div>
      <p><strong>{t("import.formats.direct")}</strong> {t("import.formats.direct_list")}</p>
      <p><strong>{t("import.formats.additional")}</strong> {t("import.formats.additional_list")}</p>
      <p>{t("import.formats.provider_features")}</p>
    </div>
  </details>

  <Field
    label={t("import.content")}
    hint={t("import.content_hint")}
  >
    <textarea
      rows="10"
      value={content}
      disabled={busy}
      oninput={(event) => updateContent((event.currentTarget as HTMLTextAreaElement).value)}
      placeholder={t("example.zone_file")}
    ></textarea>
  </Field>

  {#if importState === "loaded" && hasContent && !staleNotice}
    <div class="message ok compact-status" role="status">
      <strong>{t("import.message.file_read")}</strong>
      <span>{t("import.message.preview_possible")}</span>
    </div>
  {/if}

  {#if staleNotice}
    <div class="message warn compact-status" role="status">
      <strong>{t("import.message.preview_discarded")}</strong>
      <span>{staleNotice}</span>
    </div>
  {/if}

  <div class="protection-note">
    <strong>{t("import.protected.label")}</strong>
    <span>{t("import.protected.detail")}</span>
  </div>

  <label class="checkbox replace-option">
    <input
      type="checkbox"
      checked={replaceAll}
      disabled={busy}
      onchange={(event) => updateReplaceAll((event.currentTarget as HTMLInputElement).checked)}
    />
    <span>{t("import.replace.label")}</span>
  </label>
  <span class="hint">
    {t("import.replace.hint")}
  </span>

  {#if importState === "reading" || importState === "previewing" || importState === "applying"}
    <div class="message progress-message" role="status" aria-live="polite">
      <span class="spinner" aria-hidden="true"></span>
      <span>
        {importState === "reading" ? t("import.progress.reading") :
         importState === "previewing" ? t("import.progress.parsing") :
         t("import.progress.applying")}
      </span>
    </div>
  {/if}

  {#if operationError}
    <div class="message error" role="alert">
      <strong>{t("import.error.process_failed")}</strong>
      <span>{operationError}</span>
    </div>
  {/if}

  {#if preview}
    <div class="section preview-section">
      <div class="preview-head">
        <div>
          <strong>{t("import.preview.title")}</strong>
          <span class="source-label">{preview.source_label || t("import.preview.zone_file")}</span>
        </div>
        <div class="preview-badges">
          {#if preview.comparison_available}
            <span class="comparison ok">{t("import.preview.compared")}</span>
          {:else}
            <span class="comparison warn">{t("import.preview.parser_only")}</span>
          {/if}
          {#if preview.can_apply}
            <span class="comparison ok">{t("import.preview.applicable")}</span>
          {:else}
            <span class="comparison critical">{t("import.preview.locked")}</span>
          {/if}
        </div>
      </div>

      <div class="preview-meta">
        <span><strong>{t("import.preview.target_zone")}</strong> {preview.zone}</span>
        <span><strong>{t("import.preview.origin")}</strong> {preview.origin || "—"}</span>
        <span><strong>{t("import.preview.input")}</strong> {t("import.preview.size_lines", { size: formatBytes(preview.input_bytes), lines: preview.input_lines })}</span>
        <span><strong>{t("import.preview.fallback_ttl")}</strong> {t("common.unit.seconds_short", { seconds: preview.default_ttl })}</span>
        <span><strong>{t("import.preview.parser")}</strong> {t("common.unit.ms", { value: preview.parse_ms })}</span>
        <span><strong>{t("import.preview.primary")}</strong> {t("common.unit.ms", { value: preview.primary_compare_ms })}</span>
        <span><strong>{t("import.preview.total")}</strong> {t("common.unit.ms", { value: preview.total_ms })}</span>
      </div>

      {#if preview.note}
        <div class="message ok compact-status" role="status">
          <strong>{t("import.preview.done")}</strong>
          <span>{preview.note}</span>
        </div>
      {/if}

      <div class="summary-grid">
        <div class="summary-item"><span>{t("import.preview.rrsets_read")}</span><strong>{preview.counts.parsed_rrsets}</strong></div>
        <div class="summary-item"><span>{t("import.preview.importable")}</span><strong>{preview.counts.importable_rrsets}</strong></div>
        <div class="summary-item create"><span>{t("common.state.new")}</span><strong>{preview.counts.create}</strong></div>
        <div class="summary-item update"><span>{t("common.action.change")}</span><strong>{preview.counts.update}</strong></div>
        <div class="summary-item"><span>{t("common.state.unchanged_short")}</span><strong>{preview.counts.unchanged}</strong></div>
        <div class="summary-item delete"><span>{t("common.action.delete")}</span><strong>{preview.counts.delete}</strong></div>
        <div class="summary-item"><span>{t("import.preview.skipped")}</span><strong>{preview.counts.skipped}</strong></div>
        <div class="summary-item"><span>{t("import.preview.single_values")}</span><strong>{preview.counts.parsed_records}</strong></div>
      </div>

      {#if preview.blocking_reasons.length > 0}
        <div class="message warn compact-message">
          <strong>{t("import.preview.why_locked")}</strong>
          <ul>
            {#each preview.blocking_reasons as reason (reason)}
              <li>{reason}</li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if preview.normalizations.length > 0}
        <div class="message ok compact-message">
          <strong>{t("import.preview.normalized")}</strong>
          <ul>
            {#each preview.normalizations as normalization (normalization)}
              <li>{normalization}</li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if preview.errors.length > 0}
        <div class="message error compact-message">
          <strong>{t("import.preview.errors", { count: preview.errors.length })}</strong>
          <ul>
            {#each preview.errors as error (error)}
              <li>{error}</li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if preview.warnings.length > 0}
        <div class="message warn compact-message">
          <strong>{t("import.preview.warnings", { count: preview.warnings.length })}</strong>
          <ul>
            {#each preview.warnings as warning (warning)}
              <li>{warning}</li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if preview.skipped.length > 0}
        <div class="message compact-message">
          <strong>{t("import.preview.skipped_count", { count: preview.skipped.length })}</strong>
          <ul>
            {#each preview.skipped as skipped (skipped)}
              <li>{skipped}</li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if preview.diff.length > 0}
        <div class="table-wrap diff-table">
          <table>
            <thead>
              <tr>
                <SortHeader sort={diffSort} key="action" label={t("common.field.action")} />
                <SortHeader sort={diffSort} key="name" label={t("common.field.name")} />
                <SortHeader sort={diffSort} key="type" label={t("common.field.type")} />
                <SortHeader sort={diffSort} key="ttl" label={t("terms.ttl")} />
                <SortHeader sort={diffSort} key="content" label={t("records.field.content")} />
              </tr>
            </thead>
            <tbody>
              {#each diffSort.apply(preview.diff) as item, index (index)}
                <tr class:muted-row={item.action === "unchanged"}>
                  <td><span class="action-badge {item.action}">{actionLabel(item.action)}</span></td>
                  <td class="mono">{item.name}</td>
                  <td>{item.type}</td>
                  <td class="mono">{item.ttl}</td>
                  <td class="contents">{item.contents.join(" | ") || "—"}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else if preview.errors.length === 0 && preview.counts.importable_rrsets > 0}
        <div class="message ok">{t("import.preview.no_changes")}</div>
      {/if}

      {#if canApply}
        <p class="apply-hint">{t("import.preview.bound_hint")}</p>
      {/if}
    </div>
  {/if}

  {#snippet footer()}
    <div class="import-footer-state" class:error-state={Boolean(operationError)}>
      <span class="footer-dot" class:active={busy} class:ready={canApply}></span>
      <span>{footerStatus()}</span>
    </div>
    <div class="footer-spacer"></div>
    <button type="button" class="btn ghost" data-cancel disabled={importState === "applying"} onclick={() => (open = false)}>{t("common.action.cancel")}</button>
    <button
      type="button"
      class="btn secondary"
      data-confirm
      disabled={!canPreview}
      onclick={runPreview}
      title={inputTooLarge ? t("import.error.limit_exceeded") : !hasContent ? t("import.hint.load_first") : t("import.hint.recheck")}
    >
      {importState === "previewing" ? t("import.state.previewing") : previewCurrent ? t("import.action.redo_preview") : t("import.action.preview")}
    </button>
    {#if previewCurrent}
      <button
        type="button"
        class="btn {destructive ? 'danger' : 'primary'}"
        disabled={!canApply}
        onclick={apply}
        title={!canApply ? (preview?.blocking_reasons?.[0] ?? t("import.hint.not_applicable")) : t("import.hint.apply")}
      >
        {importState === "applying" ? t("import.state.importing") : t("common.action.apply_changes")}
      </button>
    {/if}
  {/snippet}
</Modal>

<style>
  .import-intro {
    display: flex;
    flex-direction: column;
    gap: .2rem;
    margin-bottom: .75rem;
  }

  .import-intro span { color: var(--text-muted); font-size: 12.5px; }

  .import-steps {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: .45rem;
    margin-bottom: .9rem;
  }

  .import-step {
    display: flex;
    align-items: center;
    gap: .55rem;
    min-width: 0;
    padding: .55rem .65rem;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-sunken);
    color: var(--text-muted);
  }

  .import-step > span:last-child { display: grid; min-width: 0; }
  .import-step strong { color: var(--text); font-size: 12.5px; }
  .import-step small { font-size: 11px; }
  .import-step.done { border-color: color-mix(in srgb, var(--ok) 35%, var(--border)); }
  .import-step.active { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 5%, var(--surface-sunken)); }

  .step-number {
    display: inline-grid;
    place-items: center;
    width: 23px;
    height: 23px;
    flex: 0 0 23px;
    border: 1px solid var(--border-strong);
    border-radius: 50%;
    font-size: 11px;
    font-weight: 700;
  }

  .import-step.done .step-number { color: var(--ok); border-color: var(--ok); }
  .import-step.active .step-number { color: var(--accent); border-color: var(--accent); }

  .drop-zone {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: .25rem;
    min-height: 104px;
    margin-bottom: 1rem;
    padding: 1rem;
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-lg);
    background: var(--surface-sunken);
    cursor: pointer;
    text-align: center;
    transition: border-color .15s ease, background .15s ease;
  }

  .drop-zone:hover { border-color: var(--accent); }
  .drop-zone.busy { opacity: .65; cursor: not-allowed; }
  .file-input { position: absolute; inline-size: 1px; block-size: 1px; opacity: 0; pointer-events: none; }
  .drop-title { font-weight: 600; }
  .drop-hint { color: var(--text-muted); font-size: 12px; }
  .selected-file { margin-top: .35rem; color: var(--text); font-size: 12.5px; }

  .compatibility-help {
    margin: -.35rem 0 1rem;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-sunken);
    color: var(--text-muted);
    font-size: 12px;
  }

  .compatibility-help summary {
    padding: .55rem .7rem;
    color: var(--text);
    cursor: pointer;
    font-weight: 600;
  }

  .compatibility-help div { padding: 0 .7rem .65rem 1.7rem; }
  .compatibility-help p { margin: .2rem 0; }

  .compact-status {
    display: flex;
    gap: .35rem;
    margin-top: .65rem;
  }

  .protection-note {
    display: flex;
    gap: .45rem;
    margin: .8rem 0 .9rem;
    padding: .65rem .75rem;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-sunken);
    color: var(--text-muted);
    font-size: 12.5px;
  }

  .protection-note strong { color: var(--text); white-space: nowrap; }
  .replace-option { margin-top: .4rem; }

  .progress-message {
    display: flex;
    align-items: center;
    gap: .6rem;
    margin-top: 1rem;
  }

  .spinner {
    width: 14px;
    height: 14px;
    border: 2px solid var(--border-strong);
    border-top-color: var(--accent);
    border-radius: 50%;
    animation: spin .8s linear infinite;
    flex: 0 0 auto;
  }

  @keyframes spin { to { transform: rotate(360deg); } }

  .preview-section { margin-top: 1rem; }
  .preview-head { display: flex; justify-content: space-between; gap: 1rem; align-items: center; margin-bottom: .55rem; }
  .preview-head > div:first-child { display: flex; align-items: center; gap: .55rem; min-width: 0; }
  .preview-badges { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: .35rem; }
  .source-label { color: var(--text-muted); font-size: 12px; }

  .preview-meta {
    display: flex;
    flex-wrap: wrap;
    gap: .35rem 1rem;
    margin-bottom: .75rem;
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .preview-meta strong { color: var(--text); font-weight: 600; }

  .comparison, .action-badge {
    display: inline-flex;
    align-items: center;
    width: max-content;
    border-radius: 999px;
    padding: .12rem .48rem;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
  }

  .comparison.ok { color: var(--ok); background: var(--ok-bg); }
  .comparison.warn { color: var(--warn); background: var(--warn-bg); }
  .comparison.critical { color: var(--critical); background: var(--critical-bg); }

  .summary-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(90px, 1fr));
    gap: .5rem;
    margin-bottom: .9rem;
  }

  .summary-item {
    display: flex;
    flex-direction: column;
    gap: .1rem;
    padding: .55rem .65rem;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-sunken);
  }

  .summary-item span { color: var(--text-muted); font-size: 11px; }
  .summary-item strong { font-size: 18px; line-height: 1.2; }
  .summary-item.create strong { color: var(--ok); }
  .summary-item.update strong { color: var(--warn); }
  .summary-item.delete strong { color: var(--critical); }

  .compact-message ul { margin: .35rem 0 0; padding-left: 1.1rem; }
  .compact-message li + li { margin-top: .15rem; }
  .diff-table { max-height: 360px; overflow: auto; }
  .muted-row { opacity: .68; }

  .action-badge.create { color: var(--ok); background: var(--ok-bg); }
  .action-badge.update, .action-badge.write { color: var(--warn); background: var(--warn-bg); }
  .action-badge.delete { color: var(--critical); background: var(--critical-bg); }
  .action-badge.unchanged { color: var(--text-muted); background: var(--surface-raised); }

  .apply-hint { margin: .7rem 0 0; color: var(--text-muted); font-size: 12px; }

  .import-footer-state {
    display: flex;
    align-items: center;
    gap: .45rem;
    min-width: 0;
    max-width: 46%;
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .import-footer-state > span:last-child {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .import-footer-state.error-state { color: var(--critical); }

  .footer-dot {
    width: 7px;
    height: 7px;
    flex: 0 0 7px;
    border-radius: 50%;
    background: var(--text-faint);
  }

  .footer-dot.active { background: var(--accent); }
  .footer-dot.ready { background: var(--ok); }

  @media (max-width: 900px) {
    .summary-grid { grid-template-columns: repeat(2, minmax(90px, 1fr)); }
    .protection-note { flex-direction: column; gap: .15rem; }
    .preview-head { align-items: flex-start; flex-direction: column; }
    .preview-badges { justify-content: flex-start; }
    .import-footer-state { display: none; }
  }

  @media (max-width: 620px) {
    .import-steps { grid-template-columns: 1fr; }
  }
</style>
