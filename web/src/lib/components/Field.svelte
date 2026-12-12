<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Snippet } from "svelte";

  interface Props {
    label: string;
    /** Set only when the text explains a non-obvious effect. */
    hint?: string;
    error?: string;
    optional?: boolean;
    children: Snippet;
  }

  let { label, hint, error, optional = false, children }: Props = $props();
</script>

<div class="field" class:has-error={Boolean(error)}>
  <!-- The label wraps the control: that establishes the association without
       every caller having to assign an id. -->
  <label>
    <span class="field-label">
      {label}
      {#if optional}<span class="optional">{t("common.state.optional")}</span>{/if}
    </span>
    {@render children()}
  </label>
  {#if error}
    <span class="field-error">{error}</span>
  {:else if hint}
    <span class="hint">{hint}</span>
  {/if}
</div>
