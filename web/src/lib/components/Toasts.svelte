<script lang="ts">
  import { toasts } from "$lib/stores/toasts.store.svelte";
</script>

<div class="toasts" aria-live="polite">
  {#each toasts.items as toast (toast.id)}
    <button type="button" class="toast {toast.tone}" onclick={() => toasts.dismiss(toast.id)}>
      {toast.text}
    </button>
  {/each}
</div>
