<script lang="ts">
  import type { Tone } from "$lib/formatting/status";

  interface Props {
    label: string;
    tone?: Tone;
    /** Without the dot when the status is not a health statement. */
    plain?: boolean;
    title?: string;
  }

  let { label, tone = "neutral", plain = false, title }: Props = $props();
</script>

<span class="badge {tone}" class:plain {title}>{label}</span>
