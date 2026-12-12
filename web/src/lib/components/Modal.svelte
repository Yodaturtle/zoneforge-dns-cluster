<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Snippet } from "svelte";

  interface Props {
    title: string;
    open: boolean;
    /** Kept for existing callers; the same as size "l". */
    wide?: boolean;
    /**
     * One of the standard sizes: xs confirmation, s short form, m standard
     * form or detail view, l form with a table, xl log or preview with a fixed
     * height. Defaults to m, or l with wide.
     */
    size?: "xs" | "s" | "m" | "l" | "xl";
    /** Optional primary action rendered in the default footer. */
    confirmLabel?: string;
    cancelLabel?: string;
    /** Destructive dialogs start focus on the cancel action. */
    danger?: boolean;
    busy?: boolean;
    busyLabel?: string;
    onconfirm?: () => void;
    oncancel: () => void;
    children: Snippet;
    footer?: Snippet;
  }

  let {
    title, open = $bindable(), wide = false, size,
    confirmLabel, cancelLabel = t("common.action.cancel"), danger = false, busy = false, busyLabel = "…",
    onconfirm, oncancel, children, footer,
  }: Props = $props();

  let dialogElement = $state<HTMLDivElement | null>(null);
  let previouslyFocused: HTMLElement | null = null;

  $effect(() => {
    if (!open) return;

    previouslyFocused = document.activeElement as HTMLElement | null;

    // Move focus into the dialog: destructive actions start on cancel,
    // normal dialogs prefer the confirmation action.
    const target = danger
      ? dialogElement?.querySelector<HTMLElement>("[data-cancel]")
      : dialogElement?.querySelector<HTMLElement>("[data-confirm]")
        ?? dialogElement?.querySelector<HTMLElement>("[data-cancel]");
    target?.focus();

    return () => previouslyFocused?.focus();
  });

  function onKeydown(event: KeyboardEvent) {
    if (event.key === "Escape") {
      event.preventDefault();
      oncancel();
      return;
    }

    if (event.key !== "Tab" || !dialogElement) return;

    // Keep keyboard focus inside the modal while the background is inert.
    const focusable = dialogElement.querySelectorAll<HTMLElement>(
      "button:not([disabled]), [href], input:not([disabled]), select, textarea, [tabindex]:not([tabindex='-1'])");
    if (focusable.length === 0) return;

    const first = focusable[0];
    const last = focusable[focusable.length - 1];

    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
</script>

<svelte:window onkeydown={open ? onKeydown : undefined} />

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="overlay" onmousedown={(event) => { if (event.target === event.currentTarget) oncancel(); }}>
    <div
      class="modal size-{size ?? (wide ? "l" : "m")}"
      bind:this={dialogElement}
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <form
        class="modal-form"
        onsubmit={(event) => {
          event.preventDefault();
          if (!danger && !busy && onconfirm) onconfirm();
        }}
      >
        <div class="modal-head">
          <span class="modal-title">{title}</span>
          <button type="button" class="modal-close" aria-label={t("common.action.close")} onclick={oncancel}>×</button>
        </div>

        <div class="modal-body">
          {@render children()}
        </div>

        <div class="modal-foot">
          {#if footer}
            {@render footer()}
          {:else}
            <button type="button" class="btn ghost" data-cancel onclick={oncancel}>{cancelLabel}</button>
            {#if confirmLabel}
              <button
                type={danger ? "button" : "submit"}
                class="btn {danger ? 'danger' : 'primary'}"
                data-confirm
                disabled={busy || !onconfirm}
                onclick={danger ? onconfirm : undefined}
              >
                {busy ? busyLabel : confirmLabel}
              </button>
            {/if}
          {/if}
        </div>
      </form>
    </div>
  </div>
{/if}
