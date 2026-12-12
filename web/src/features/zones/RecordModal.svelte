<script lang="ts">
  import { t } from "$lib/i18n";
  import { untrack } from "svelte";
  import type { RecordTypeInfo, RecordValueTemplate, RRset } from "$lib/api/types";
  import Modal from "$lib/components/Modal.svelte";
  import Field from "$lib/components/Field.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import TemplateValueInput from "./TemplateValueInput.svelte";
  import RecordConflictDialog from "./RecordConflictDialog.svelte";
  import { toasts } from "$lib/stores/toasts.store.svelte";
  import { deleteRecord, listRecords, recordEditorConfig, saveRecord } from "./zones.api";
  import { listTemplatesForZone } from "./templates.api";
  import { companionValues as suggestCompanion, isIPv4, isIPv6 } from "./value-templates";

  interface Props {
    open: boolean;
    zoneId: string;
    zoneName: string;
    rrset: RRset | null;
    existingRecords?: RRset[];
    onsaved: () => void;
  }

  let {
    open = $bindable(), zoneId, zoneName, rrset, existingRecords = [], onsaved,
  }: Props = $props();

  const DNS_TARGET_TYPES = new Set(["CNAME", "NS", "PTR", "ALIAS", "DNAME"]);

  interface MXValue {
    priority: string;
    target: string;
  }

  interface SRVValue {
    priority: string;
    weight: string;
    port: string;
    target: string;
  }

  let name = $state("@");
  let type = $state("A");
  let ttl = $state(300);
  let defaultTtl = $state(300);
  let values = $state<string[]>([""]);
  let mxValues = $state<MXValue[]>([{ priority: "10", target: "" }]);
  let srvValues = $state<SRVValue[]>([{ priority: "10", weight: "5", port: "", target: "" }]);
  let txtValue = $state("");
  let error = $state("");
  let busy = $state(false);
  let deleteOpen = $state(false);
  let conflictOpen = $state(false);
  // The types for which a record set already exists at the name.
  let conflictTypes = $state<string[]>([]);

  // With a new A record the AAAA record of the same name can be created at
  // the same time. If the IPv4 address matches a stored value, the IPv6
  // address of the stored value with the same name is filled in.
  const COMPANION_TYPE = "AAAA";
  let withCompanion = $state(false);
  let companionList = $state<string[]>([""]);
  // As long as nobody edited the IPv6 field, it follows the IPv4 address.
  let companionFollows = $state(true);
  let types = $state<RecordTypeInfo[]>([]);
  let valueTemplates = $state<RecordValueTemplate[]>([]);
  let templateWarning = $state("");

  $effect(() => {
    if (types.length !== 0) return;
    void recordEditorConfig().then((config) => {
      types = config.types;
      const previousDefault = defaultTtl;
      defaultTtl = config.defaultTtl;
      if (open && rrset === null && ttl === previousDefault) ttl = config.defaultTtl;
    });
  });

  $effect(() => {
    if (!open) return;
    const currentZone = zoneId;
    void listTemplatesForZone(currentZone).then((catalog) => {
      valueTemplates = catalog.values ?? [];
      templateWarning = catalog.remote_error
        ? t("templates.remote_unreachable_local_ok")
        : "";
    }).catch(() => {
      valueTemplates = [];
      templateWarning = t("templates.error.values_load_failed");
    });
  });

  $effect(() => {
    if (!open) return;

    // Only opening the dialog or changing the edited RRset may reset the form.
    // In particular, the currently selected type must not become a dependency
    // here, otherwise selecting MX/TXT/etc. immediately jumps back to A.
    const currentRRset = rrset;
    const fallbackTtl = untrack(() => defaultTtl);
    const initialType = currentRRset?.type ?? "A";
    const initial = currentRRset?.contents?.length ? [...currentRRset.contents] : [""];

    name = currentRRset?.relative ?? "@";
    type = initialType;
    ttl = currentRRset?.ttl ?? fallbackTtl;
    values = initial.map((value) => displayValue(value, initialType));
    mxValues = initialType === "MX"
      ? initial.map(parseMXContent)
      : [{ priority: "10", target: "" }];
    srvValues = initialType === "SRV"
      ? initial.map(parseSRVContent)
      : [{ priority: "10", weight: "5", port: "", target: "" }];
    txtValue = initial.join("\n");
    error = "";
    withCompanion = false;
    companionList = [""];
    companionFollows = true;
  });

  let selected = $derived(types.find((entry) => entry.name === type));
  let allowsMultiple = $derived(selected?.multiple ?? true);
  let isTextHeavy = $derived(type === "TXT");
  let isMX = $derived(type === "MX");
  let isSRV = $derived(type === "SRV");
  let matchingTemplates = $derived(valueTemplates.filter((entry) => entry.type === type));
  let companionTemplates = $derived(valueTemplates.filter((entry) => entry.type === COMPANION_TYPE));
  let companionOffered = $derived(rrset === null && type === "A");
  let companionActive = $derived(companionOffered && withCompanion);
  let companionContents = $derived(companionList.map((value) => value.trim()).filter((value) => value !== ""));

  $effect(() => {
    // Reads the IPv4 addresses and the stored values; writes only the IPv6
    // field. The stored values arrive after the dialog opens, hence an effect
    // rather than a call when ticking the box.
    if (!companionActive || !companionFollows) return;
    const suggested = suggestCompanion(values, matchingTemplates, companionTemplates);
    const next = suggested.length > 0 ? suggested : [""];
    const current = untrack(() => companionList);
    if (next.length !== current.length || next.some((value, index) => value !== current[index])) {
      companionList = next;
    }
  });

  function setCompanionValue(index: number, raw: string) {
    companionFollows = false;
    const cleaned = removeTrailingLineEndings(raw);
    companionList = companionList.map((value, current) => current === index ? cleaned : value);
  }

  function addCompanionValue() {
    companionFollows = false;
    companionList = [...companionList, ""];
  }

  function removeCompanionValue(index: number) {
    companionFollows = false;
    companionList = companionList.length <= 1 ? [""] : companionList.filter((_, current) => current !== index);
  }

  let contents = $derived.by(() => {
    if (isTextHeavy) {
      return txtValue.split("\n").filter((line) => line !== "");
    }
    if (isMX) {
      return mxValues
        .filter((entry) => entry.target.trim() !== "")
        .map((entry) => `${entry.priority.trim()} ${sanitizeMXTarget(entry.target)}`);
    }
    if (isSRV) {
      return srvValues
        .filter((entry) => entry.target.trim() !== "")
        .map((entry) => `${entry.priority.trim()} ${entry.weight.trim()} ${entry.port.trim()} ${sanitizeSRVTarget(entry.target)}`);
    }
    return values.map((value) => sanitizeValue(value, type)).filter((value) => value !== "");
  });

  const TTL_PRESETS = [
    { value: 300, label: t("records.ttl_preset.5m") },
    { value: 600, label: t("records.ttl_preset.10m") },
    { value: 3600, label: t("records.ttl_preset.1h") },
    { value: 86400, label: t("records.ttl_preset.1d") },
  ];

  function stripTrailingRootDot(value: string): string {
    const trimmed = value.trim();
    if (trimmed === ".") return trimmed;
    return trimmed.replace(/\.+$/, "");
  }

  function displayValue(value: string, recordType: string): string {
    if (DNS_TARGET_TYPES.has(recordType)) return stripTrailingRootDot(value);
    if (recordType === "SRV") {
      const fields = value.trim().split(/\s+/);
      if (fields.length === 4) fields[3] = stripTrailingRootDot(fields[3]);
      return fields.join(" ");
    }
    return value;
  }

  function removeTrailingLineEndings(value: string): string {
    return value.replace(/(?:\r?\n)+$/g, "");
  }

  function sanitizeValue(value: string, _recordType: string): string {
    return removeTrailingLineEndings(value);
  }

  function sanitizeMXTarget(value: string): string {
    return stripTrailingRootDot(removeTrailingLineEndings(value));
  }

  function parseMXContent(content: string): MXValue {
    const parts = content.trim().split(/\s+/).filter(Boolean);
    if (parts.length >= 2 && /^\d+$/.test(parts[0])) {
      return { priority: parts[0], target: sanitizeMXTarget(parts.slice(1).join(" ")) };
    }
    return { priority: "10", target: sanitizeMXTarget(content) };
  }

  function sanitizeSRVTarget(value: string): string {
    return stripTrailingRootDot(removeTrailingLineEndings(value));
  }

  function parseSRVContent(content: string): SRVValue {
    const parts = content.trim().split(/\s+/).filter(Boolean);
    if (parts.length === 4 && parts.slice(0, 3).every((part) => /^\d+$/.test(part))) {
      return {
        priority: parts[0],
        weight: parts[1],
        port: parts[2],
        target: sanitizeSRVTarget(parts[3]),
      };
    }
    return { priority: "10", weight: "5", port: "", target: sanitizeSRVTarget(content) };
  }

  function plainValuesForType(): string[] {
    if (type === "TXT") {
      const current = txtValue.split("\n").filter((value) => value !== "");
      return current.length > 0 ? current : [""];
    }
    if (type === "MX") {
      const current = mxValues.map((entry) => entry.target).filter((value) => value.trim() !== "");
      return current.length > 0 ? current : [""];
    }
    if (type === "SRV") {
      const current = srvValues.map((entry) => entry.target).filter((value) => value.trim() !== "");
      return current.length > 0 ? current : [""];
    }
    return values.length > 0 ? [...values] : [""];
  }

  function changeType(nextType: string) {
    if (type === nextType) return;

    const previousValues = plainValuesForType();
    type = nextType;

    if (nextType === "TXT") {
      txtValue = previousValues.join("\n");
      return;
    }
    if (nextType === "MX") {
      mxValues = previousValues.map((target) => ({
        priority: "10",
        target: sanitizeMXTarget(target),
      }));
      return;
    }
    if (nextType === "SRV") {
      srvValues = previousValues.map((target) => ({
        priority: "10",
        weight: "5",
        port: "",
        target: sanitizeSRVTarget(target),
      }));
      return;
    }

    values = previousValues.map((value) => sanitizeValue(value, nextType));
    if (!(types.find((entry) => entry.name === nextType)?.multiple ?? true)) {
      values = [values[0] ?? ""];
    }
  }

  function setValue(index: number, raw: string) {
    const cleaned = sanitizeValue(raw, type);
    values = values.map((value, current) => current === index ? cleaned : value);
  }

  function updateMXPriority(index: number, input: HTMLInputElement) {
    mxValues = mxValues.map((entry, current) => current === index
      ? { ...entry, priority: input.value }
      : entry);
  }

  function setMXTarget(index: number, raw: string) {
    const cleaned = sanitizeMXTarget(raw);
    mxValues = mxValues.map((entry, current) => current === index
      ? { ...entry, target: cleaned }
      : entry);
  }

  function addMXValue() {
    mxValues = [...mxValues, { priority: "10", target: "" }];
  }

  function removeMXValue(index: number) {
    if (mxValues.length <= 1) {
      mxValues = [{ priority: "10", target: "" }];
      return;
    }
    mxValues = mxValues.filter((_, current) => current !== index);
  }

  function updateSRVNumber(index: number, field: "priority" | "weight" | "port", input: HTMLInputElement) {
    srvValues = srvValues.map((entry, current) => current === index
      ? { ...entry, [field]: input.value }
      : entry);
  }

  function setSRVTarget(index: number, raw: string) {
    const cleaned = sanitizeSRVTarget(raw);
    srvValues = srvValues.map((entry, current) => current === index
      ? { ...entry, target: cleaned }
      : entry);
  }

  function addSRVValue() {
    srvValues = [...srvValues, { priority: "10", weight: "5", port: "", target: "" }];
  }

  function removeSRVValue(index: number) {
    if (srvValues.length <= 1) {
      srvValues = [{ priority: "10", weight: "5", port: "", target: "" }];
      return;
    }
    srvValues = srvValues.filter((_, current) => current !== index);
  }

  function addValue() {
    values = [...values, ""];
  }

  function removeValue(index: number) {
    if (values.length <= 1) {
      values = [""];
      return;
    }
    values = values.filter((_, current) => current !== index);
  }

  function normalizedRelativeName(raw: string): string {
    const value = (raw.trim() || "@").toLowerCase();
    if (value === "@") return "@";

    const withoutDot = value.replace(/\.+$/, "");
    const zone = zoneName.trim().toLowerCase().replace(/\.+$/, "");
    if (withoutDot === zone) return "@";
    if (withoutDot.endsWith(`.${zone}`)) {
      return withoutDot.slice(0, -(zone.length + 1));
    }
    return withoutDot;
  }

  function findExistingRecord(records: RRset[], recordType: string = type): RRset | null {
    const wantedName = normalizedRelativeName(name);
    const wantedType = recordType.trim().toUpperCase();
    return records.find((entry) =>
      normalizedRelativeName(entry.relative) === wantedName
      && entry.type.trim().toUpperCase() === wantedType) ?? null;
  }

  function contentComparisonKey(recordType: string, content: string): string {
    const upper = recordType.trim().toUpperCase();
    const fields = content.trim().split(/\s+/);

    if (DNS_TARGET_TYPES.has(upper)) return stripTrailingRootDot(content).toLowerCase();
    if (upper === "MX" && fields.length === 2) {
      return `${fields[0]} ${stripTrailingRootDot(fields[1]).toLowerCase()}`;
    }
    if (upper === "SRV" && fields.length === 4) {
      return `${fields[0]} ${fields[1]} ${fields[2]} ${stripTrailingRootDot(fields[3]).toLowerCase()}`;
    }
    return content;
  }

  function mergeContents(existing: string[], added: string[], recordType: string): string[] {
    const result = [...existing];
    const seen = new Set(existing.map((value) => contentComparisonKey(recordType, value)));
    for (const value of added) {
      const key = contentComparisonKey(recordType, value);
      if (seen.has(key)) continue;
      seen.add(key);
      result.push(value);
    }
    return result;
  }

  type ConflictAction = "none" | "append" | "replace";

  /**
   * Writes a record set. When adding, the new values are merged with the
   * newest readable state and its TTL is kept; if the set no longer exists,
   * it is created as entered.
   */
  async function writeRecord(recordType: string, newContents: string[], action: ConflictAction, latest: RRset[]) {
    const upper = recordType.trim().toUpperCase();
    let saveContents = newContents;
    let saveTtl = Number(ttl) || defaultTtl;

    if (action === "append") {
      const existing = findExistingRecord(latest, upper);
      if (existing) {
        saveContents = mergeContents(existing.contents, newContents, upper);
        saveTtl = existing.ttl;
      }
    }

    await saveRecord(zoneId, {
      name: name.trim() || "@",
      type: upper,
      ttl: saveTtl,
      contents: saveContents,
      ...(!rrset && upper === "TXT" ? { append: true } : {}),
      ...(rrset ? { original_name: rrset.relative, original_type: rrset.type } : {}),
    });
  }

  function finishSaved() {
    toasts.ok(t("records.message.saved"));
    conflictOpen = false;
    open = false;
    onsaved();
  }

  async function persist(action: ConflictAction) {
    // Read again before merging. The warning is based on the table already
    // loaded; the merge uses the newest readable state, so no outdated value
    // list is overwritten knowingly.
    const latest = action === "append" ? await listRecords(zoneId) : existingRecords;
    const companion = companionActive ? [...companionContents] : [];

    await writeRecord(type, contents, action, latest);
    if (companion.length === 0) {
      finishSaved();
      return;
    }

    try {
      await writeRecord(COMPANION_TYPE, companion, action, latest);
    } catch (caught) {
      // The first record is written. The dialog becomes the one for the
      // second: what can still be saved is exactly that one, with the values
      // entered.
      const reason = caught instanceof Error ? caught.message : t("common.error.unknown_lower");
      const saved = type;
      type = COMPANION_TYPE;
      values = companion;
      withCompanion = false;
      conflictOpen = false;
      onsaved();
      error = t("records.message.companion_failed", { saved, companion: COMPANION_TYPE, reason });
      return;
    }
    finishSaved();
  }

  async function resolveConflict(action: "append" | "replace") {
    if (conflictTypes.length === 0) return;

    busy = true;
    error = "";
    try {
      await persist(action);
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("records.error.save_failed");
      conflictOpen = false;
    } finally {
      busy = false;
    }
  }

  async function submit() {
    error = "";

    if (contents.length === 0) {
      error = t("records.error.value_required");
      return;
    }

    if (type === "MX") {
      const emailLike = mxValues.find((entry) => entry.target.includes("@"));
      if (emailLike) {
        error = t("records.error.mx_target");
        return;
      }
      const invalidPriority = mxValues.find((entry) => entry.target.trim() !== ""
        && (!/^\d+$/.test(entry.priority) || Number(entry.priority) < 0 || Number(entry.priority) > 65535));
      if (invalidPriority) {
        error = t("records.error.mx_priority");
        return;
      }
    }

    if (type === "SRV") {
      const emailLike = srvValues.find((entry) => entry.target.includes("@"));
      if (emailLike) {
        error = t("records.error.srv_target");
        return;
      }
      const invalid = srvValues.find((entry) => entry.target.trim() !== ""
        && [entry.priority, entry.weight, entry.port].some((value) => !/^\d+$/.test(value) || Number(value) < 0 || Number(value) > 65535));
      if (invalid) {
        error = t("records.error.srv_numbers");
        return;
      }
    }

    if (!allowsMultiple && contents.length > 1) {
      error = t("records.error.single_value", { type });
      return;
    }

    if (companionActive) {
      // Both records are written one after the other. Whatever can be checked
      // beforehand is checked beforehand, so the first is not written while
      // the second fails on a typo.
      if (companionContents.length === 0) {
        error = t("records.error.ipv6_required");
        return;
      }
      const badV4 = contents.find((value) => !isIPv4(value));
      if (badV4 !== undefined) {
        error = t("records.error.not_ipv4", { value: badV4 });
        return;
      }
      const badV6 = companionContents.find((value) => !isIPv6(value));
      if (badV6 !== undefined) {
        error = t("records.error.not_ipv6", { value: badV6 });
        return;
      }
    }

    if (!rrset && type.trim().toUpperCase() !== "TXT") {
      const wanted = [type.trim().toUpperCase(), ...(companionActive ? [COMPANION_TYPE] : [])];
      const existing = wanted.filter((recordType) => findExistingRecord(existingRecords, recordType) !== null);
      if (existing.length > 0) {
        conflictTypes = existing;
        conflictOpen = true;
        return;
      }
    }

    busy = true;
    try {
      await persist("none");
    } catch (caught) {
      error = caught instanceof Error ? caught.message : t("records.error.save_failed");
    } finally {
      busy = false;
    }
  }

  async function remove() {
    if (!rrset) return;

    busy = true;
    try {
      await deleteRecord(zoneId, rrset.relative, rrset.type);
      toasts.ok(t("records.message.rrset_deleted"));
      deleteOpen = false;
      open = false;
      onsaved();
    } catch (caught) {
      toasts.error(caught instanceof Error ? caught.message : t("records.error.delete_failed"));
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  bind:open
  title={rrset ? t("records.action.edit_named", { name: rrset.relative, type: rrset.type }) : t("records.action.create")}
  {busy}
  onconfirm={submit}
  oncancel={() => (open = false)}
>
  <Field
    label={t("common.field.name")}
    hint={t("records.hint.apex", { zone: zoneName })}
  >
    <div class="name-input">
      <input type="text" bind:value={name} placeholder="@" />
      <span class="name-suffix">.{zoneName}</span>
    </div>
  </Field>

  <Field label={t("common.field.type")} hint={rrset ? t("records.hint.type_change", { hint: selected?.hint ?? "" }) : selected?.hint}>
    <select value={type}
            onchange={(event) => changeType(event.currentTarget.value)}>
      {#each types as entry (entry.name)}
        <option value={entry.name}>{entry.name} — {entry.label}</option>
      {/each}
      {#if types.length === 0}
        <option value={type}>{type}</option>
      {/if}
    </select>
  </Field>

  <Field label={t("records.field.ttl_long")}>
    <div class="ttl-input">
      <input type="number" bind:value={ttl} min="1" />
      {#each TTL_PRESETS as preset (preset.value)}
        <button
          type="button"
          class="btn ghost small"
          class:active={ttl === preset.value}
          onclick={() => (ttl = preset.value)}
        >{preset.label}</button>
      {/each}
    </div>
  </Field>

  <Field
    label={isMX ? t("records.group.mail") : isSRV ? t("records.group.services") : allowsMultiple ? t("common.field.values") : t("common.field.value")}
    hint={isTextHeavy
      ? t("records.hint.txt")
      : isMX
        ? t("records.hint.mx")
        : isSRV
          ? t("records.hint.srv")
        : DNS_TARGET_TYPES.has(type)
          ? t("records.hint.target_name")
          : allowsMultiple
            ? t("records.hint.multi_value")
            : t("records.hint.single_value")}
  >
    {#if isMX}
      <div class="record-value-list mx-value-list">
        {#each mxValues as entry, index}
          <div class="mx-value-row">
            <label class="inline-field mx-priority">
              <span>{t("records.field.priority")}</span>
              <input
                type="number"
                min="0"
                max="65535"
                step="1"
                inputmode="numeric"
                value={entry.priority}
                aria-label={t("records.mx.priority_numbered", { number: index + 1 })}
                oninput={(event) => updateMXPriority(index, event.currentTarget)}
              />
            </label>
            <label class="inline-field mx-target">
              <span>{t("records.group.mail")}</span>
              <TemplateValueInput
                value={entry.target}
                templates={matchingTemplates}
                placeholder={t("example.mail_host")}
                ariaLabel={t("records.mx.server_numbered", { number: index + 1 })}
                onvalue={(value) => setMXTarget(index, value)}
              />
            </label>
            {#if mxValues.length > 1}
              <button type="button" class="btn ghost small value-remove mx-remove"
                      aria-label={t("records.mx.remove_numbered", { number: index + 1 })}
                      onclick={() => removeMXValue(index)}>×</button>
            {/if}
          </div>
        {/each}
        <button type="button" class="btn secondary small value-add" onclick={addMXValue}>
          {t("records.mx.add")}
        </button>
      </div>
    {:else if isSRV}
      <div class="record-value-list srv-value-list">
        {#each srvValues as entry, index}
          <div class="srv-value-row">
            <div class="srv-number-grid">
              <label class="inline-field srv-priority">
                <span>{t("records.field.priority")}</span>
                <input type="number" min="0" max="65535" step="1" inputmode="numeric"
                       value={entry.priority} aria-label={t("records.srv.priority_numbered", { number: index + 1 })}
                       oninput={(event) => updateSRVNumber(index, "priority", event.currentTarget)} />
              </label>
              <label class="inline-field srv-weight">
                <span>{t("records.srv.weight")}</span>
                <input type="number" min="0" max="65535" step="1" inputmode="numeric"
                       value={entry.weight} aria-label={t("records.srv.weight_numbered", { number: index + 1 })}
                       oninput={(event) => updateSRVNumber(index, "weight", event.currentTarget)} />
              </label>
              <label class="inline-field srv-port">
                <span>{t("common.field.port")}</span>
                <input type="number" min="0" max="65535" step="1" inputmode="numeric"
                       value={entry.port} aria-label={t("records.srv.port_numbered", { number: index + 1 })}
                       oninput={(event) => updateSRVNumber(index, "port", event.currentTarget)} />
              </label>
            </div>
            <div class="srv-target-row">
              <label class="inline-field srv-target">
                <span>{t("common.field.target")}</span>
                <TemplateValueInput
                  value={entry.target}
                  templates={matchingTemplates}
                  placeholder={t("example.service_host")}
                  ariaLabel={t("records.srv.target_numbered", { number: index + 1 })}
                  onvalue={(value) => setSRVTarget(index, value)}
                />
              </label>
              {#if srvValues.length > 1}
                <button type="button" class="btn ghost small value-remove srv-remove"
                        aria-label={t("records.srv.remove_numbered", { number: index + 1 })}
                        onclick={() => removeSRVValue(index)}>×</button>
              {/if}
            </div>
          </div>
        {/each}
        <button type="button" class="btn secondary small value-add" onclick={addSRVValue}>
          {t("records.srv.add")}
        </button>
      </div>
    {:else if isTextHeavy}
      <TemplateValueInput
        value={txtValue}
        templates={matchingTemplates}
        multiline
        rows={6}
        ariaLabel={t("records.field.txt_value")}
        onvalue={(value) => (txtValue = value)}
      />
    {:else}
      <div class="record-value-list">
        {#each values as value, index}
          <div class="record-value-row">
            <TemplateValueInput
              value={value}
              templates={matchingTemplates}
              ariaLabel={t("records.value.numbered", { number: index + 1 })}
              onvalue={(next) => setValue(index, next)}
            />
            {#if allowsMultiple && values.length > 1}
              <button type="button" class="btn ghost small value-remove"
                      aria-label={t("records.value.remove_numbered", { number: index + 1 })}
                      onclick={() => removeValue(index)}>×</button>
            {/if}
          </div>
        {/each}
        {#if allowsMultiple}
          <button type="button" class="btn secondary small value-add" onclick={addValue}>
            {t("records.value.add")}
          </button>
        {/if}
      </div>
    {/if}
  </Field>

  {#if companionOffered}
    <label class="checkbox companion-toggle">
      <input type="checkbox" bind:checked={withCompanion} onchange={() => (companionFollows = true)} />
      <span>{t("records.companion.create_aaaa")}</span>
    </label>

    {#if withCompanion}
      <Field label={companionList.length > 1 ? t("records.field.ipv6_addresses") : t("records.type.aaaa.label")}>
        <div class="record-value-list">
          {#each companionList as value, index}
            <div class="record-value-row">
              <TemplateValueInput
                value={value}
                templates={companionTemplates}
                ariaLabel={t("records.field.ipv6_numbered", { number: index + 1 })}
                onvalue={(next) => setCompanionValue(index, next)}
              />
              {#if companionList.length > 1}
                <button type="button" class="btn ghost small value-remove"
                        aria-label={t("records.companion.remove_ipv6_numbered", { number: index + 1 })}
                        onclick={() => removeCompanionValue(index)}>×</button>
              {/if}
            </div>
          {/each}
          <button type="button" class="btn secondary small value-add" onclick={addCompanionValue}>
            {t("records.companion.add_ipv6")}
          </button>
        </div>
      </Field>
    {/if}
  {/if}

  {#if templateWarning}
    <p class="hint">{templateWarning}</p>
  {/if}

  {#if error}
    <p class="message error">{error}</p>
  {/if}

  {#snippet footer()}
    {#if rrset}
      <button type="button" class="btn danger" onclick={() => (deleteOpen = true)}>
        {t("records.action.delete_rrset")}
      </button>
    {/if}
    <div class="footer-spacer"></div>
    <button type="button" class="btn ghost" onclick={() => (open = false)}>{t("common.action.cancel")}</button>
    <button type="submit" class="btn primary" disabled={busy}>
      {busy ? "…" : t("common.action.save")}
    </button>
  {/snippet}
</Modal>

{#if rrset}
  <ConfirmDialog
    bind:open={deleteOpen}
    title={t("records.action.delete_named", { name: rrset.relative, type: rrset.type })}
    danger
    {busy}
    confirmLabel={t("common.action.delete")}
    facts={[
      [t("common.state.will_be_removed"), `${rrset.contents.length} ${rrset.contents.length === 1 ? t("common.field.value") : t("common.field.values")}`],
      [t("records.applies_to.label"), t("records.applies_to.primary")],
    ]}
    onconfirm={remove}
    oncancel={() => (deleteOpen = false)}
  />
{/if}

<RecordConflictDialog
  bind:open={conflictOpen}
  name={normalizedRelativeName(name)}
  type={conflictTypes.join(t("common.and"))}
  {busy}
  onappend={() => void resolveConflict("append")}
  onreplace={() => void resolveConflict("replace")}
  oncancel={() => { conflictOpen = false; conflictTypes = []; }}
/>
