<script lang="ts">
  interface Props {
    /** What was done last; empty before anything was. A screen reader says it. */
    text: string;
    /**
     * Another one for each time it is said: a screen reader says the same words
     * again when they are written anew, and not else.
     */
    turn?: unknown;
    /** The word on its button; none when nothing can be undone. */
    undo?: string | undefined;
    /** The keys that do the same, for a screen reader. */
    keys?: string | undefined;
    /** The one of them that is shown. */
    hint?: string | undefined;
    onundo: () => void;
  }

  const { text, turn, undo, keys, hint, onundo }: Props = $props();
</script>

<div class="toast" class:is-empty={!text && !undo}>
  <p role="status">{#key turn}<span>{text}</span>{/key}</p>
  {#if undo}
    <button type="button" aria-keyshortcuts={keys} onclick={onundo}>
      <span>{undo}</span>
      {#if hint}<kbd aria-hidden="true">{hint}</kbd>{/if}
    </button>
  {/if}
</div>

<style>
  .toast {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-4);
    min-block-size: var(--space-target-touch);
    padding-inline: var(--space-4);
    border-radius: var(--radius-lg);
    background: var(--color-heading);
    color: var(--color-bg);
    font: var(--font-body-sm);
  }

  .is-empty {
    visibility: hidden;
  }

  p {
    min-inline-size: 0;
    overflow-wrap: anywhere;
  }

  button {
    display: flex;
    flex-shrink: 0;
    align-items: center;
    gap: var(--space-2);
    min-block-size: var(--space-target-touch);
    padding-inline: var(--space-2);
    border: none;
    background: none;
    color: var(--toast-action-foreground);
    font: var(--font-label);
    cursor: pointer;
  }

  button span {
    text-decoration: underline;
  }

  button:focus-visible {
    outline-color: var(--toast-action-foreground);
    outline-offset: var(--focus-ring-offset-inset);
  }
</style>
