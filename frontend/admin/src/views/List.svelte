<script lang="ts">
  import { Dialog } from "@tabellarius/ui";
  import { onMount, tick } from "svelte";
  import { hashOf } from "../address.ts";
  import type { Message, WeekLeft, WeekList } from "../api.ts";
  import Bar from "../Bar.svelte";
  import type { Desk } from "../desk.svelte.ts";
  import { kindsOf, ofList } from "../gestures.ts";
  import Letter from "../Letter.svelte";
  import { offerOf } from "../saved.ts";
  import { day, senderOf, subjectOf, t } from "../text.ts";

  const { desk }: { desk: Desk } = $props();
  const id = $props.id();

  let weeks: WeekLeft[] = $state.raw([]);
  /** The week that is chosen, which is on the screen once its list came. */
  let chosen: number | null = $state(null);
  let shown: (WeekList & { week: number }) | undefined = $state.raw();
  let isDone = $state(false);
  let read: Message | undefined = $state.raw();
  let heading: HTMLElement | undefined = $state();
  /** What the button does: the rows and the ticks of one moment. */
  const gesture = $derived(shown && ofList(shown.week, shown.messages, desk.ticks));

  /** Shows what is left of the week that was on the screen, or of one that is ready. */
  const load = async () => {
    const left = await desk.run(() => desk.api.weeks());
    if (!("value" in left)) return;
    weeks = left.value.weeks;
    const same =
      weeks.find((of) => of.week_unix_ms === desk.week) ??
      weeks.find((of) => of.waits === null) ??
      weeks[0];
    isDone = !same;
    if (same) {
      await list(same.week_unix_ms);
    } else {
      clear();
      await toTop();
    }
  };

  const list = async (week: number) => {
    chosen = week;
    const found = await desk.run(() => desk.api.week(week));
    if (!("value" in found)) {
      // The rows that are there are still of the week before.
      chosen = shown?.week ?? null;
      return;
    }
    shown = { ...found.value, week };
    desk.week = week;
    const messages = new Set(found.value.messages.map(({ message }) => message));
    if (found.value.waits === null) desk.lists(week, messages);
    desk.listed = messages;
    await toTop();
  };

  const toTop = async () => {
    await tick();
    scrollTo(0, 0);
    heading?.focus({ preventScroll: true });
  };

  const label = async () => {
    if (!gesture) return;
    const done = await desk.does(gesture, (count) => t("done.list", { count }));
    if (!done) return;
    // They have their labels: whatever comes next, none of them is to be labelled.
    clear();
    await load();
  };

  const clear = () => {
    shown = undefined;
    desk.listed = new Set();
  };

  const open = async (message: string) => {
    if (desk.isBusy) {
      desk.missed();
      return;
    }
    const shown = await desk.run(() => desk.api.message(message));
    if ("value" in shown) {
      read = shown.value;
    } else if (shown.failure === "message_gone") {
      desk.ticks.delete(message);
      desk.says(t("done.gone", { count: 1 }));
      await load();
    }
  };

  /** Nothing is ticked while a gesture is under way: it has what it labels. */
  const held = (event: MouseEvent) => {
    if (!desk.isBusy) return;
    event.preventDefault();
    desk.missed();
  };

  const start = async () => {
    if (!desk.progress) await desk.count();
    if (desk.door === "none") await load();
  };

  onMount(() => {
    desk.undone = load;
    desk.redone = load;
    start();
    return () => {
      desk.undone = desk.redone = undefined;
      desk.listed = new Set();
    };
  });
</script>

<div class="view" aria-busy={desk.isBusy}>
  <h1 bind:this={heading} tabindex="-1">{t("view.list")}</h1>
  {#if shown}
    {#if shown.waits === null}<p>{t("list.why")}</p>{/if}
    <div class="week">
      <label for={id}>{t("list.week")}</label>
      <select
        {id}
        bind:value={chosen}
        onchange={() => chosen !== null && list(chosen)}
        disabled={desk.isBusy}
      >
        {#each weeks as { week_unix_ms: at, messages } (at)}
          <option value={at}>{t("list.week.left", { day: day(at), count: messages })}</option>
        {/each}
      </select>
    </div>
    {#if shown.waits !== null}
      <div class="card">
        {#if shown.waits === "queue"}
          <p>{t("list.queue")}</p>
          <p><a href={hashOf("queue")}>{t("list.to_queue")}</a></p>
        {:else}
          <p>{t("list.under_way")}</p>
        {/if}
      </div>
    {:else}
    <ul class="rows" aria-label={t("list.messages")}>
      {#each shown.messages as row (row.message)}
        <li class:is-spam={desk.ticks.has(row.message)}>
          <label>
            <input
              type="checkbox"
              checked={desk.ticks.has(row.message)}
              aria-disabled={desk.isBusy}
              onclick={held}
              onchange={() => shown && desk.tick(row.message, shown.week)}
            />
            <span class="mark">{t("label.spam")}</span>
            <span class="sender">{senderOf(row)}</span>
            <span class="words">
              <span class="subject">{subjectOf(row)}</span>
              <span class="preview">{row.preview}</span>
            </span>
          </label>
          <button
            type="button"
            class="button is-small"
            aria-label={t("list.read.of", { subject: subjectOf(row) })}
            onclick={() => open(row.message)}
          >
            {t("list.read")}
          </button>
        </li>
      {/each}
    </ul>
    {/if}
  {:else if isDone}
    <div class="card">
      {#if desk.progress?.labeled}
        <h2>{t("list.all_done")}</h2>
        <p>{t("list.all_done.why")}</p>
      {:else}
        <h2>{t("list.empty")}</h2>
        <p>{t("list.empty.why")}</p>
      {/if}
    </div>
  {:else if desk.isBusy}
    <p class="muted">{t("page.loading")}</p>
  {:else}
    <button type="button" class="button retry" onclick={load}>{t("page.retry")}</button>
  {/if}
</div>

<Bar {desk}>
  {#if gesture && gesture.changes.length > 0}
    {#if desk.here}<p class="unsaved">{offerOf(desk.here)}</p>{/if}
    <button type="button" class="button is-primary" onclick={label}>
      {t("list.label", kindsOf(gesture.changes))}
    </button>
  {/if}
</Bar>

{#if read}
  <Dialog title={subjectOf(read)} isWide onclose={() => (read = undefined)}>
    <Letter message={read} />
    {#snippet actions(close)}
      <button type="button" class="button" onclick={close}>
        {t("list.close")}
      </button>
    {/snippet}
  </Dialog>
{/if}

<style>
  .view {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-4) var(--space-6) var(--space-6);
  }

  h1 {
    font: var(--font-title-conversation);
  }

  h2 {
    font: var(--font-title-empty);
  }

  .retry {
    align-self: start;
  }

  .week {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-3);
    font: var(--font-label);
  }

  select {
    min-block-size: var(--space-target-touch);
    padding-inline: var(--space-3);
    border: 1px solid var(--color-field-border);
    border-radius: var(--radius-lg);
    background: var(--color-field);
    color: var(--color-text);
    font: var(--font-body-sm);
  }

  .rows {
    border: 1px solid var(--color-line);
    border-radius: var(--radius-2xl);
    background: var(--color-surface);
    overflow: hidden;
  }

  li {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    padding-inline: var(--space-4);
    border-inline-start: var(--space-selection-bar) solid transparent;
    font: var(--font-body-sm);
  }

  li:not(:first-child) {
    border-block-start: 1px solid var(--color-line);
  }

  li:hover {
    background: var(--color-surface-2);
  }

  .is-spam,
  .is-spam:hover {
    border-inline-start-color: var(--color-accent);
    background: var(--color-accent-soft);
  }

  li label {
    display: grid;
    flex: 1;
    grid-template-columns: auto auto minmax(0, 2fr) minmax(0, 5fr);
    align-items: center;
    gap: var(--space-3);
    min-inline-size: 0;
    min-block-size: var(--space-target-touch);
    cursor: pointer;
  }

  input {
    inline-size: var(--checkbox-size);
    block-size: var(--checkbox-size);
    margin: 0;
    accent-color: var(--color-accent);
    cursor: pointer;
  }

  li:has(:focus-visible) {
    outline: var(--focus-ring-outline);
    outline-offset: var(--focus-ring-offset-inset);
  }

  .mark {
    color: var(--color-muted);
  }

  .is-spam .mark {
    color: var(--color-accent-text);
    font-weight: var(--nav-item-active-fontWeight);
  }

  .sender,
  .words {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .subject {
    color: var(--color-heading);
    font-weight: var(--nav-item-active-fontWeight);
  }

  .preview {
    color: var(--color-muted);
  }

  @media (max-width: 767px) {
    .view {
      padding-inline: var(--space-phone-margin);
    }

    li {
      align-items: start;
      padding: var(--space-2) var(--space-3);
    }

    li label {
      grid-template-columns: auto minmax(0, 1fr);
      gap: var(--space-1) var(--space-2);
    }

    .sender,
    .words {
      grid-column: 1 / -1;
      overflow-wrap: anywhere;
      white-space: normal;
    }

    .preview {
      display: -webkit-box;
      overflow: hidden;
      -webkit-box-orient: vertical;
      -webkit-line-clamp: 2;
      line-clamp: 2;
    }
  }
</style>
