<script lang="ts">
  import { Dialog } from "@tabellarius/ui";
  import { hashOf, isFromOutside, opened, type View, VIEWS } from "./address.ts";
  import Conflicts from "./Conflicts.svelte";
  import { Desk } from "./desk.svelte.ts";
  import Door from "./Door.svelte";
  import mark from "./mark.svg";
  import { endOf, offerOf } from "./saved.ts";
  import { WARN_MINUTES } from "./session.ts";
  import { type Key, t } from "./text.ts";
  import Differences from "./views/Differences.svelte";
  import List from "./views/List.svelte";
  import Queue from "./views/Queue.svelte";
  import Report from "./views/Report.svelte";

  const NAMES: Record<View, Key> = {
    queue: "view.queue",
    list: "view.list",
    differences: "view.differences",
    report: "view.report",
  };

  const desk = new Desk();
  desk.start(
    isFromOutside(performance.getEntriesByType("navigation") as PerformanceNavigationTiming[]),
  );

  // The address has another view, or a link was opened in this very tab.
  const moved = () => {
    const what = opened(location.hash);
    if ("token" in what) desk.start();
    else desk.view = what.view;
  };

  const bars = $derived.by(() => {
    if (!desk.progress) return [];
    const { labeled, labels_needed, spam, spam_needed } = desk.progress;
    return [
      { name: t("progress.labels"), value: labeled, max: labels_needed },
      { name: t("progress.spam"), value: spam, max: spam_needed },
    ];
  });

  const end = $derived(endOf(desk.unsaved, desk.ticks.size));

  /** Has the browser ask before it closes what is saved nowhere. */
  const closing = (event: BeforeUnloadEvent) => {
    if (desk.isHolding) event.preventDefault();
  };

  const skip = (event: MouseEvent) => {
    event.preventDefault();
    document.querySelector<HTMLElement>("main h1")?.focus();
  };
</script>

<svelte:head>
  <title>{t("page.title", { page: t(NAMES[desk.view]) })}</title>
</svelte:head>

<svelte:window
  onhashchange={moved}
  onbeforeunload={closing}
  onkeydown={() => desk.isActive()}
  onpointerdown={() => desk.isActive()}
  onwheel={() => desk.isActive()}
/>
<svelte:document onvisibilitychange={() => document.hidden || desk.look()} />

{#if desk.door !== "none"}
  <Door
    door={desk.door}
    labels={desk.door === "signed_out" ? end : desk.unsaved.map(offerOf)}
    onretry={() => desk.retry()}
  />
{:else}
  <div class="desk" class:is-full={desk.view === "queue"}>
    <a class="skip" href={hashOf(desk.view)} onclick={skip}>{t("page.skip")}</a>
    <header>
      <div class="brand">
        <img src={mark} alt="" />
        <span>{t("page.wordmark")}</span>
      </div>
      <nav aria-label={t("page.sections")}>
        {#each VIEWS as view (view)}
          <a href={hashOf(view)} aria-current={view === desk.view ? "page" : undefined}>
            {t(NAMES[view])}
          </a>
        {/each}
      </nav>
      {#if desk.progress}
        <div class="progress">
          <p>{t("progress", { ...desk.progress })}</p>
          <div class="bars">
            {#each bars as { name, value, max } (name)}
              <progress aria-label={name} {value} {max}></progress>
            {/each}
          </div>
        </div>
      {/if}
    </header>
    {#if desk.trouble}
      <p class="banner is-failing trouble" role="alert">{desk.trouble}</p>
    {/if}
    {#if desk.conflicts.length > 0}
      <Conflicts {desk} />
    {/if}
    {#if desk.elsewhere.length > 0}
      <div class="banner lost">
        <div>
          {#each desk.elsewhere as one (one)}<p>{offerOf(one)}</p>{/each}
        </div>
        <div class="buttons">
          <button type="button" class="button is-small" onclick={() => desk.again()}>
            {t("unsaved.again")}
          </button>
          <button type="button" class="button is-small" onclick={() => desk.forget()}>
            {t("unsaved.forget")}
          </button>
        </div>
      </div>
    {/if}
    <main>
      {#if desk.view === "queue"}
        <Queue {desk} />
      {:else if desk.view === "list"}
        <List {desk} />
      {:else if desk.view === "differences"}
        <Differences {desk} />
      {:else}
        <Report {desk} />
      {/if}
    </main>
  </div>

  {#if desk.standing === "idle_ends"}
    <Dialog title={t("session.idle.title")} onclose={() => desk.stay()}>
      <p>{t("session.idle.why", { minutes: WARN_MINUTES })}</p>
      {#each end as sentence (sentence)}<p>{sentence}</p>{/each}
      {#snippet actions(close)}
        <button type="button" class="button is-primary" onclick={close}>
          {t("session.idle.stay")}
        </button>
      {/snippet}
    </Dialog>
  {:else if desk.standing === "ends"}
    <Dialog title={t("session.end.title")} onclose={() => desk.warned()}>
      <p>{t("session.end.why", { minutes: WARN_MINUTES })}</p>
      {#each end as sentence (sentence)}<p>{sentence}</p>{/each}
      {#snippet actions(close)}
        <button type="button" class="button is-primary" onclick={close}>
          {t("session.end.close")}
        </button>
      {/snippet}
    </Dialog>
  {/if}
{/if}

<style>
  .desk {
    display: flex;
    flex-direction: column;
    box-sizing: border-box;
    min-block-size: 100dvh;
  }

  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-6);
    padding: var(--space-2) var(--space-6);
    border-block-end: 1px solid var(--color-line);
    background: var(--color-surface);
  }

  .brand {
    display: flex;
    align-items: center;
    gap: var(--brand-lockup-gap);
    color: var(--color-heading);
    font: var(--font-wordmark);
    letter-spacing: var(--tracking-wordmark);
  }

  .brand img {
    inline-size: var(--brand-lockup-mark-header);
    block-size: var(--brand-lockup-mark-header);
  }

  nav {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
  }

  nav a {
    display: flex;
    align-items: center;
    min-block-size: var(--space-target-touch);
    padding-inline: var(--space-3);
    border-block-end: var(--space-selection-bar) solid transparent;
    color: var(--color-text);
    font: var(--font-body-sm);
    text-decoration: none;
  }

  nav a:hover {
    background: var(--color-surface-2);
  }

  nav a[aria-current] {
    border-color: var(--color-accent);
    color: var(--color-accent-text);
    font-weight: var(--nav-item-active-fontWeight);
  }

  .progress {
    margin-inline-start: auto;
    font: var(--font-label);
  }

  .bars {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--space-2);
    margin-block-start: var(--space-1);
  }

  progress {
    display: block;
    inline-size: 100%;
    block-size: var(--progress-track-height);
    border: none;
    border-radius: var(--radius-full);
    background: var(--color-field);
    appearance: none;
    overflow: hidden;
  }

  progress::-webkit-progress-bar {
    background: var(--color-field);
  }

  progress::-webkit-progress-value {
    background: var(--color-accent);
  }

  progress::-moz-progress-bar {
    background: var(--color-accent);
  }

  .trouble,
  .lost {
    margin: var(--space-3) var(--space-6) 0;
  }

  .buttons {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  main {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-block-size: 0;
  }

  .skip {
    position: absolute;
    z-index: 2;
    inset-block-start: var(--space-2);
    inset-inline-start: var(--space-2);
    padding: var(--space-2) var(--space-4);
    border-radius: var(--radius-lg);
    background: var(--color-surface);
  }

  .skip:not(:focus) {
    clip-path: inset(50%);
  }

  /* The message then has all the room that is left. */
  @media (min-width: 768px) and (min-height: 600px) {
    .is-full {
      block-size: 100dvh;
    }
  }

  @media (max-width: 767px) {
    header {
      gap: var(--space-1);
      padding: var(--space-1) var(--space-phone-margin) var(--space-2);
    }

    .brand {
      display: none;
    }

    nav {
      inline-size: 100%;
      justify-content: space-between;
      gap: 0;
    }

    nav a {
      padding-inline: var(--space-1);
      font: var(--font-meta);
    }

    .progress {
      inline-size: 100%;
    }

    .trouble,
    .lost {
      margin-inline: var(--space-phone-margin);
    }
  }
</style>
