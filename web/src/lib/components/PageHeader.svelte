<script lang="ts">
  import { t } from "$lib/i18n";
  import type { Snippet } from "svelte";

  interface Props {
    title: string;
    subtitle?: string;
    /** Actions are on the right of the header, frequent ones first. */
    actions?: Snippet;
    /** Back navigation for detail pages, as a visible button. */
    back?: { label: string; href: string };
    /** Status indicator next to the title. */
    status?: Snippet;
  }

  let { title, subtitle, actions, back, status }: Props = $props();

  import { router } from "$lib/navigation/router.svelte";
</script>

<header class="page-head">
  {#if back}
    <button
      type="button"
      class="btn secondary back-button"
      title={t("common.action.back_to", { target: back.label })}
      onclick={() => router.go(back.href)}
    >← {back.label}</button>
  {/if}

  <div class="page-head-text">
    <h1 class="page-title">{title}</h1>
    {#if subtitle}
      <p class="page-subtitle">{subtitle}</p>
    {/if}
  </div>

  {#if status}
    <div class="page-status">{@render status()}</div>
  {/if}

  {#if actions}
    <div class="page-actions">{@render actions()}</div>
  {/if}
</header>
