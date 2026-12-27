<script lang="ts">
  import type { Snippet } from "svelte";
  import { scrolls } from "./frame.ts";

  interface Props {
    /** Its title, which names it. */
    title: string;
    /** Whether it has the room of what is read, and not of a question. */
    isWide?: boolean;
    /** Called when it is closed, by Escape too. */
    onclose: () => void;
    children: Snippet;
    /** Its buttons, which are given what closes it. */
    actions: Snippet<[close: () => void]>;
  }

  const { title, isWide = false, onclose, children, actions }: Props = $props();
  const id = $props.id();

  let dialog: HTMLDialogElement | undefined = $state();
  let heading: HTMLElement | undefined = $state();
  const close = () => dialog?.close();

  // The browser keeps the focus inside, and gives it back when it is closed.
  const open = (shown: HTMLDialogElement) => {
    shown.showModal();
    // Else a browser may give it to the message that is read, and Escape with it.
    if (isWide) heading?.focus();
    return () => shown.close();
  };
</script>

<dialog bind:this={dialog} class:is-wide={isWide} aria-labelledby={id} {@attach open} {onclose}>
  <h2 bind:this={heading} {id} tabindex="-1" {@attach scrolls}>{title}</h2>
  <div class="body">{@render children()}</div>
  <div class="actions">{@render actions(close)}</div>
</dialog>

<style>
  dialog {
    box-sizing: border-box;
    inline-size: min(var(--dialog-width), 100% - 2 * var(--space-phone-margin));
    max-block-size: calc(100dvh - 2 * var(--space-phone-margin));
    padding: var(--space-6);
    border: none;
    border-radius: var(--radius-3xl);
    background: var(--color-surface);
    color: var(--color-text);
    box-shadow: var(--dialog-shadow);
  }

  dialog[open] {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  dialog.is-wide {
    inline-size: min(var(--space-portal-content-max), 100% - 2 * var(--space-phone-margin));
    block-size: 100dvh;
  }

  dialog::backdrop {
    background: var(--dialog-backdrop);
  }

  @media (prefers-color-scheme: dark) {
    dialog {
      outline: 1px solid var(--color-field-border);
    }
  }

  h2 {
    max-block-size: 3lh;
    flex-shrink: 0;
    font: var(--font-title-dialog);
    overflow-y: auto;
  }

  .body {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-3);
    min-block-size: 0;
    overflow-y: auto;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: var(--space-3);
  }
</style>
