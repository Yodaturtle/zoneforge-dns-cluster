<script lang="ts">
  import type { Snippet } from "svelte";

  interface Props {
    title: string;
    description?: string;
    actions?: Snippet;
  }

  let { title, description, actions }: Props = $props();
</script>

<div class="empty">
  <div class="empty-title">{title}</div>
  {#if description}
    <p class="empty-text">{description}</p>
  {/if}
  {#if actions}
    <div class="empty-actions">{@render actions()}</div>
  {/if}
</div>
