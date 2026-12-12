<script lang="ts">
  interface Props {
    text: string;
  }

  let { text }: Props = $props();
</script>

<button type="button" class="help-tip" aria-label={text} data-tip={text}>?</button>

<style>
  .help-tip {
    position: relative;
    display: inline-grid;
    place-items: center;
    width: 16px;
    height: 16px;
    margin-left: .25rem;
    padding: 0;
    border: 1px solid var(--border-strong);
    border-radius: 50%;
    background: transparent;
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 700;
    line-height: 1;
    cursor: help;
    vertical-align: middle;
    outline: none;
  }

  .help-tip:hover,
  .help-tip:focus-visible {
    color: var(--text);
    border-color: var(--accent);
  }

  .help-tip::after {
    content: attr(data-tip);
    position: absolute;
    left: 50%;
    bottom: calc(100% + 8px);
    z-index: 50;
    width: max-content;
    max-width: min(320px, 70vw);
    transform: translate(-50%, 4px);
    padding: .5rem .6rem;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow-lg);
    color: var(--text);
    font-size: 12px;
    font-weight: 400;
    line-height: 1.4;
    white-space: normal;
    opacity: 0;
    pointer-events: none;
    transition: opacity .12s ease, transform .12s ease;
  }

  .help-tip:hover::after,
  .help-tip:focus-visible::after {
    opacity: 1;
    transform: translate(-50%, 0);
  }
</style>
