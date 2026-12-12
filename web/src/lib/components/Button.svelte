<script lang="ts">
  import type { Snippet } from "svelte";

  interface Props {
    variant?: "primary" | "secondary" | "ghost" | "danger";
    size?: "normal" | "small";
    type?: "button" | "submit";
    disabled?: boolean;
    title?: string;
    onclick?: (event: MouseEvent) => void;
    children: Snippet;
  }

  let {
    variant = "secondary",
    size = "normal",
    type = "button",
    disabled = false,
    title,
    onclick,
    children,
  }: Props = $props();
</script>

<button
  class="btn {variant} {size}"
  {type}
  {disabled}
  {title}
  {onclick}
>
  {@render children()}
</button>
