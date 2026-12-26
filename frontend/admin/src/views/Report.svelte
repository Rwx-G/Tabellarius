<script lang="ts">
  import { onMount } from "svelte";
  import type { Found, Shown } from "../api.ts";
  import Bar from "../Bar.svelte";
  import type { Desk } from "../desk.svelte.ts";
  import { reportOf, shownName } from "../report.ts";
  import { t } from "../text.ts";

  const { desk }: { desk: Desk } = $props();

  let found: Found | undefined = $state.raw();
  let heading: HTMLElement | undefined = $state();
  const report = $derived(found && reportOf(found));

  const PILLS: Record<Shown, string> = {
    shown: "pill is-passing",
    not_yet: "pill",
    not_met: "pill is-failing",
  };

  const load = async () => {
    const asked = await desk.run(() => desk.api.report());
    if ("value" in asked) found = asked.value;
    await desk.count();
  };

  onMount(() => {
    desk.undone = load;
    desk.redone = load;
    heading?.focus();
    load();
    return () => (desk.undone = desk.redone = undefined);
  });
</script>

<div class="view" aria-busy={desk.isBusy}>
  <h1 bind:this={heading} tabindex="-1">{t("view.report")}</h1>
  {#if found?.is_lost}
    <p>{t("report.lost")}</p>
  {:else if report}
    <section class="card">
      <h2>{report.proof}</h2>
      <ul class="conditions" aria-label={t("report.conditions")}>
        {#each report.conditions as { shown, text } (text)}
          <li><span class={PILLS[shown]}>{shownName(shown)}</span><span>{text}</span></li>
        {/each}
      </ul>
      {#each report.notes as note (note)}
        <p class="banner">{note}</p>
      {/each}
    </section>
    {#each report.weeks as { title, sentences } (title)}
      <section class="card">
        <h2>{title}</h2>
        {#each sentences as sentence (sentence)}<p>{sentence}</p>{/each}
      </section>
    {:else}
      <p>{t("report.empty")}</p>
    {/each}
    <div class="muted">
      {#each report.always as sentence (sentence)}<p>{sentence}</p>{/each}
    </div>
  {:else if desk.isBusy}
    <p class="muted">{t("page.loading")}</p>
  {:else}
    <button type="button" class="button retry" onclick={load}>{t("page.retry")}</button>
  {/if}
</div>

{#if desk.canUndo}<Bar {desk} />{/if}

<style>
  .view {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-4);
    box-sizing: border-box;
    inline-size: 100%;
    max-inline-size: calc(var(--space-portal-content-max) + 2 * var(--space-6));
    padding: var(--space-4) var(--space-6) var(--space-6);
  }

  h1 {
    font: var(--font-title-conversation);
  }

  h2 {
    font: var(--font-title-card);
  }

  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .conditions {
    display: grid;
    gap: var(--space-2);
  }

  .conditions li {
    display: grid;
    grid-template-columns: calc(3 * var(--space-target-touch)) minmax(0, 1fr);
    align-items: baseline;
    gap: var(--space-3);
  }

  .pill {
    justify-self: start;
  }

  .retry {
    align-self: start;
  }

  @media (max-width: 767px) {
    .view {
      padding-inline: var(--space-phone-margin);
    }

    .conditions {
      gap: var(--space-4);
    }

    .conditions li {
      grid-template-columns: minmax(0, 1fr);
      gap: var(--space-1);
    }
  }
</style>
