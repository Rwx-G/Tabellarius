<script lang="ts">
  import { scrolls } from "@tabellarius/ui";
  import { onMount, tick } from "svelte";
  import { hashOf } from "../address.ts";
  import type { Label, Message } from "../api.ts";
  import Bar from "../Bar.svelte";
  import type { Desk } from "../desk.svelte.ts";
  import { type Act, areLettersOn, keepLetters } from "../keys.ts";
  import Letter from "../Letter.svelte";
  import { type Key, labelName, subjectOf, t } from "../text.ts";

  const { desk }: { desk: Desk } = $props();

  const CHOICES: { label: Label; name: Key; key: Key; said: Key }[] = [
    { label: "spam", name: "label.spam", key: "keys.spam", said: "done.spam" },
    { label: "wanted", name: "label.wanted", key: "keys.wanted", said: "done.wanted" },
  ];

  let message: Message | undefined = $state.raw();
  let isDone = $state(false);
  let areLetters = $state(areLettersOn(localStorage));
  let isInside = $state(false);
  let heading: HTMLElement | undefined = $state();

  const toHeading = async () => {
    await tick();
    heading?.focus();
  };

  /**
   * The message has the keyboard, or has it no more. The button that takes it back
   * goes away as it is pressed: what has the focus then is the heading.
   */
  const keyboard = async (is: boolean) => {
    isInside = is;
    await tick();
    if (!is && document.activeElement === document.body) heading?.focus();
  };

  /** Shows the message `id`, or what follows it when it is gone. */
  const show = async (id: string) => {
    const shown = await desk.run(() => desk.api.message(id));
    if ("value" in shown) {
      message = shown.value;
      desk.current = id;
      isDone = false;
      await toHeading();
    } else if (shown.failure === "message_gone") {
      desk.says(t("done.message_gone"));
      await follow(null);
    }
  };

  const follow = async (after: string | null) => {
    const next = await desk.run(() => desk.api.next(after));
    if (!("value" in next)) return;
    desk.progress = next.value.progress;
    if (next.value.message !== null) {
      await show(next.value.message);
    } else {
      message = undefined;
      desk.current = null;
      isDone = true;
      await toHeading();
    }
  };

  const act = async (what: Exclude<Act, "undo">) => {
    if (!message) return;
    const { message: id, label: before } = message;
    const choice = CHOICES.find(({ label }) => label === what);
    const changes = choice ? [{ message: id, subject: subjectOf(message), before, after: choice.label }] : [];
    const said = t(choice?.said ?? "done.skipped");
    const gesture = { view: "queue" as const, message: id, week: null, changes };
    const done = await desk.does(gesture, () => said);
    if (!done) return;
    const [other] = done.changed;
    if (other) {
      // It is shown with that label, for whoever sees it otherwise to say so.
      message = { ...message, label: other.label };
      await toHeading();
      return;
    }
    if (choice) message = { ...message, label: choice.label };
    await follow(id);
  };

  const switched = () => keepLetters(localStorage, areLetters);

  onMount(() => {
    desk.undone = (gesture) => {
      if (gesture.message !== null) show(gesture.message);
    };
    const start = () => (desk.current === null ? follow(null) : show(desk.current));
    // The message on the screen has its label now: the next one is to be labelled.
    desk.redone = (messages) => {
      const { current } = desk;
      if (current !== null && messages.has(current)) follow(current);
      else start();
    };
    start();
    return () => (desk.undone = desk.redone = undefined);
  });
</script>

<div class="view" aria-busy={desk.isBusy}>
  <h1 class="visually-hidden" tabindex="-1">{t("view.queue")}</h1>
  {#if message}
    <h2 bind:this={heading} tabindex="-1" {@attach scrolls}>{subjectOf(message)}</h2>
    {#if message.label}
      <p><span class="pill is-info">{labelName(message.label)}</span></p>
    {/if}
    <Letter {message} onkeyboard={keyboard} />
  {:else if isDone && !desk.progress?.labeled}
    <div class="card done">
      <h2 bind:this={heading} tabindex="-1">{t("queue.empty")}</h2>
      <p>{t("queue.empty.why")}</p>
    </div>
  {:else if isDone}
    <div class="card done">
      <h2 bind:this={heading} tabindex="-1">{t("queue.done")}</h2>
      <p>{t("queue.done.why")}</p>
      <p class="links">
        <a href={hashOf("list")}>{t("queue.done.list")}</a>
        <a href={hashOf("report")}>{t("queue.done.report")}</a>
      </p>
    </div>
  {:else if desk.isBusy}
    <p class="muted">{t("page.loading")}</p>
  {:else}
    <button type="button" class="button retry" onclick={() => follow(null)}>
      {t("page.retry")}
    </button>
  {/if}
</div>

<Bar {desk} {areLetters} onact={act} onback={isInside ? toHeading : undefined}>
  {#if message}
    <div class="choices" role="group" aria-label={t("label.group")}>
      {#each CHOICES as { label, name, key } (label)}
        <button
          type="button"
          class="button choice"
          aria-keyshortcuts={areLetters ? t(key) : undefined}
          onclick={() => act(label)}
        >
          {t(name)}
          {#if areLetters}<kbd aria-hidden="true">{t(key)}</kbd>{/if}
        </button>
      {/each}
      <button
        type="button"
        class="button choice"
        aria-keyshortcuts={areLetters ? t("keys.skip") : undefined}
        onclick={() => act("skip")}
      >
        {t("label.skip")}
        {#if areLetters}<kbd aria-hidden="true">{t("keys.skip")}</kbd>{/if}
      </button>
    </div>
    <label class="letters">
      <input type="checkbox" role="switch" bind:checked={areLetters} onchange={switched} />
      {t("keys.switch")}
      <span class="muted" aria-hidden="true">{t(areLetters ? "keys.on" : "keys.off")}</span>
    </label>
  {/if}
</Bar>

<style>
  .view {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-3);
    min-block-size: 0;
    padding: var(--space-4) var(--space-6);
  }

  h2 {
    max-block-size: 3lh;
    flex-shrink: 0;
    overflow-y: auto;
    font: var(--font-title-conversation);
    letter-spacing: var(--tracking-title-conversation);
  }

  .done {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-inline-size: var(--space-portal-content-max);
  }

  .links {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-4);
  }

  .retry {
    align-self: start;
  }

  .choices {
    display: flex;
    gap: var(--space-2);
  }

  .choice {
    min-inline-size: calc(2 * var(--space-target-touch));
  }

  .letters {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-block-size: var(--space-target-touch);
    font: var(--font-label);
    cursor: pointer;
  }

  .letters input {
    position: relative;
    box-sizing: border-box;
    inline-size: var(--switch-track-width);
    block-size: var(--switch-track-height);
    margin: 0;
    border: 2px solid var(--color-field-border);
    border-radius: var(--radius-full);
    background: var(--color-field);
    appearance: none;
    cursor: pointer;
  }

  .letters input::before {
    position: absolute;
    inset-block: var(--space-1);
    inset-inline-start: var(--space-1);
    aspect-ratio: 1;
    border-radius: var(--radius-full);
    background: var(--color-muted);
    content: "";
  }

  .letters input:checked {
    border-color: var(--color-accent);
    background: var(--color-accent);
  }

  .letters input:checked::before {
    inset-inline: auto var(--space-1);
    background: var(--color-on-accent);
  }

  @media (forced-colors: active) {
    .letters input::before {
      background: CanvasText;
    }
  }

  @media (max-width: 767px) {
    h2 {
      max-block-size: 2lh;
    }

    .view {
      padding-inline: var(--space-phone-margin);
    }

    .choices {
      inline-size: 100%;
    }

    .choice {
      flex: 1;
      min-inline-size: 0;
    }

    /* There is no letter to press without a keyboard. */
    .letters {
      min-block-size: 0;
    }

    @media (hover: none) {
      .letters,
      kbd {
        display: none;
      }
    }
  }
</style>
