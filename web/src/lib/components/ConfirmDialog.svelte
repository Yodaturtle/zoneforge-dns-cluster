<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Snippet } from "svelte";
  import Modal from "./Modal.svelte";

  interface Props {
    open: boolean;
    title: string;
    /** Comparison of what changes and what stays. */
    facts?: [string, string][];
    warning?: string;
    confirmLabel: string;
    cancelLabel?: string;
    danger?: boolean;
    busy?: boolean;
    onconfirm: () => void;
    oncancel: () => void;
    children?: Snippet;
  }

  let {
    open = $bindable(), title, facts = [], warning, confirmLabel,
    cancelLabel = t("common.action.cancel"), danger = false, busy = false,
    onconfirm, oncancel, children,
  }: Props = $props();
</script>

<Modal
  size="s"
  bind:open
  {title}
  {confirmLabel}
  {cancelLabel}
  {danger}
  {busy}
  {onconfirm}
  {oncancel}
>
  {#if children}
    {@render children()}
  {/if}

  {#if facts.length > 0}
    <ul class="fact-list">
      {#each facts as [label, value] (label + value)}
        <li><span class="fact-label">{label}</span><span>{value}</span></li>
      {/each}
    </ul>
  {/if}

  {#if warning}
    <p class="message warn">{warning}</p>
  {/if}
</Modal>
