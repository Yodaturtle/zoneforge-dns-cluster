<script lang="ts">
  import { t } from "$lib/i18n";
  import { exactTime, relativeTime } from "$lib/formatting/date";

  interface Props {
    value: string | undefined | null;
    /** Without a value, this is shown instead. */
    fallback?: string;
  }

  let { value, fallback = t("common.state.never") }: Props = $props();

  let text = $derived(value ? relativeTime(value) : fallback);
  let exact = $derived(value ? exactTime(value) : "");
</script>

<span class="time-ago" title={exact}>{text}</span>
