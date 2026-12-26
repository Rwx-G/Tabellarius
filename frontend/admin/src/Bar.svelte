<script lang="ts">
  import { Toast } from "@tabellarius/ui";
  import type { Snippet } from "svelte";
  import type { Desk } from "./desk.svelte.ts";
  import { actOf, type Act, isTaken } from "./keys.ts";
  import { t } from "./text.ts";

  interface Props {
    desk: Desk;
    /** Whether the letters do what they say. */
    areLetters?: boolean;
    /** What a key does, but for the undo. */
    onact?: (act: Exclude<Act, "undo">) => void;
    /** Takes the keyboard back from a message; none while it is here. */
    onback?: (() => void) | undefined;
    children?: Snippet;
  }

  const { desk, areLetters = false, onact, onback, children }: Props = $props();

  const slow = $derived(
    desk.isSlow ? t(desk.isMissed ? "slow.missed" : "slow") : undefined,
  );

  const pressed = (event: KeyboardEvent) => {
    const act = actOf(event, isTaken(event.target as Element | null, document), areLetters);
    if (!act) return;
    event.preventDefault();
    if (act === "undo") desk.undo();
    else onact?.(act);
  };
</script>

<svelte:window onkeydown={pressed} />

<div class="bar">
  {@render children?.()}
  <div class="last">
    {#if onback}
      <Toast text={t("keys.inside")} undo={t("keys.back")} onundo={onback} />
    {:else}
      <Toast
        text={slow ?? desk.said.text}
        turn={slow ?? desk.said}
        undo={desk.canUndo ? t("label.undo") : undefined}
        keys={areLetters ? `${t("keys.undo")} Control+Z` : "Control+Z"}
        hint={areLetters ? t("keys.undo") : undefined}
        onundo={() => desk.undo()}
      />
    {/if}
  </div>
</div>

<style>
  .bar {
    position: sticky;
    z-index: 1;
    inset-block-end: 0;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-4);
    padding: var(--space-3) var(--space-6);
    border-block-start: 1px solid var(--color-line);
    background: var(--color-surface);
  }

  .last {
    min-inline-size: 0;
    margin-inline-start: auto;
  }

  /* There it would hide most of what is labelled. */
  @media (max-height: 480px) {
    .bar {
      position: static;
    }
  }

  @media (max-width: 767px) {
    .bar {
      padding: var(--space-2) var(--space-phone-margin);
    }

    .last {
      order: -1;
      inline-size: 100%;
    }
  }
</style>
