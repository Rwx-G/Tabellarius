<script lang="ts">
  import { onMount } from "svelte";
  import type { Difference, Judged, Label, Message } from "../api.ts";
  import Bar from "../Bar.svelte";
  import type { Desk } from "../desk.svelte.ts";
  import Letter from "../Letter.svelte";
  import { type Key, labelName, points, senderOf, subjectOf, t } from "../text.ts";

  const { desk }: { desk: Desk } = $props();

  const OUTCOMES: Record<string, Key> = {
    inbox: "outcome.inbox",
    junk: "outcome.junk",
    refused: "outcome.refused",
  };
  const OTHER: Record<Label, { label: Label; name: Key; said: Key }> = {
    spam: { label: "wanted", name: "label.to_wanted", said: "done.wanted" },
    wanted: { label: "spam", name: "label.to_spam", said: "done.spam" },
  };

  let found: Difference[] = $state.raw([]);
  let next: string | null = $state(null);
  let labeled = $state(0);
  let isLoaded = $state(false);
  let read: Message | undefined = $state.raw();
  let heading: HTMLElement | undefined = $state();

  const load = async (after: string | null) => {
    const page = await desk.run(() => desk.api.differences(after));
    if (!("value" in page)) return;
    found = after === null ? page.value.messages : [...found, ...page.value.messages];
    next = page.value.next;
    labeled = page.value.labeled;
    isLoaded = true;
  };

  const relabeled = (message: string, label: Label | null) => {
    found = found.map((one) =>
      one.row.message === message ? { ...one, details: { ...one.details, label } } : one,
    );
  };

  /** Takes a message off the page that left the sample. */
  const left = (message: string) => {
    found = found.filter(({ row }) => row.message !== message);
  };

  const change = async ({ row, details: { label } }: Difference) => {
    const { message } = row;
    if (!label) return;
    const { label: after, said } = OTHER[label];
    const changes = [{ message, subject: subjectOf(row), before: label, after }];
    const gesture = { view: "differences" as const, message, week: null, changes };
    const done = await desk.does(gesture, () => t(said));
    if (done?.gone.length) left(message);
    else if (done) relabeled(message, done.changed[0] ? done.changed[0].label : after);
  };

  const toggle = async (message: string) => {
    if (read?.message === message) {
      read = undefined;
      return;
    }
    const shown = await desk.run(() => desk.api.message(message));
    if ("value" in shown) {
      read = shown.value;
    } else if (shown.failure === "message_gone") {
      desk.says(t("done.gone", { count: 1 }));
      left(message);
    }
  };

  const layersOf = ({ layers }: Judged): string =>
    layers
      .map(({ name, not_evaluated: why }) =>
        why === null ? name : t("differences.layer.missing", { layer: name, why }),
      )
      .join(", ");

  const start = async () => {
    await load(null);
    if (!desk.progress) await desk.count();
  };

  onMount(() => {
    desk.undone = ({ changes }, { gone, changed }) => {
      for (const { message, before } of changes) {
        const other = changed.find((one) => one.message === message);
        relabeled(message, other ? other.label : before);
      }
      gone.forEach(left);
    };
    desk.redone = () => load(null);
    heading?.focus();
    start();
    return () => (desk.undone = desk.redone = undefined);
  });
</script>

<div class="view" aria-busy={desk.isBusy}>
  <h1 bind:this={heading} tabindex="-1">{t("view.differences")}</h1>
  {#if found.length > 0}
    <p>{t("differences.why")}</p>
    <ol>
      {#each found as one (one.row.message)}
        {@const { row, details } = one}
        <li class="card">
          <div class="what">
            <h2>{subjectOf(row)}</h2>
            <p class="muted">{senderOf(row)}</p>
          </div>
          <div class="pills">
            <span class="pill is-info">
              {t("differences.yours", { label: labelName(details.label) })}
            </span>
            {#each new Set(details.verdicts.map(({ outcome }) => outcome)) as outcome (outcome)}
              {@const name = OUTCOMES[outcome]}
              <span class="pill">
                {t("differences.filter", { outcome: name ? t(name) : outcome })}
              </span>
            {/each}
          </div>
          <p class="preview">{row.preview}</p>
          <div class="buttons">
            {#if details.label}
              <button
                type="button"
                class="button is-small"
                disabled={desk.isBusy}
                onclick={() => change(one)}
              >
                {t(OTHER[details.label].name)}
              </button>
            {/if}
            <button
              type="button"
              class="button is-small"
              aria-expanded={read?.message === row.message}
              onclick={() => toggle(row.message)}
            >
              {t(read?.message === row.message ? "differences.hide" : "differences.read")}
            </button>
          </div>
          {#if read?.message === row.message}
            <Letter message={read} />
          {/if}
          {#each details.verdicts as { recipients, verdict }, at (at)}
            <section>
              {#if details.verdicts.length > 1}
                <h3>{t("differences.for", { recipients: recipients.join(", ") })}</h3>
              {/if}
              {#if verdict.state === "judged"}
                <p>
                  {t("differences.score", {
                    score: points(verdict.score),
                    junk: points(verdict.junk_threshold),
                    refusal: points(verdict.refusal_threshold),
                  })}
                </p>
                {#if verdict.signals.length > 0}
                  <!-- svelte-ignore a11y_no_noninteractive_tabindex: it scrolls sideways -->
                  <div
                    class="scroll"
                    role="region"
                    tabindex="0"
                    aria-label={t("differences.signals")}
                  >
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">{t("differences.signal")}</th>
                          <th scope="col">{t("differences.layer")}</th>
                          <th scope="col" class="number">{t("differences.points")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {#each verdict.signals as signal, at (at)}
                          <tr>
                            <td>
                              {signal.name}
                              {#if signal.decisive}
                                <span class="pill">{t("differences.decisive")}</span>
                              {/if}
                              {#if signal.detail}
                                <span class="muted detail">{signal.detail}</span>
                              {/if}
                            </td>
                            <td>{signal.layer}</td>
                            <td class="number">{points(signal.score)}</td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  </div>
                {:else}
                  <p class="muted">{t("differences.signals.none")}</p>
                {/if}
                {#if verdict.signals_left_out > 0}
                  <p class="muted">
                    {t("differences.signals.left_out", { count: verdict.signals_left_out })}
                  </p>
                {/if}
                <p class="muted">{t("differences.layers", { layers: layersOf(verdict) })}</p>
              {:else if verdict.state === "unreadable"}
                <p>{t("differences.unreadable", { why: verdict.why })}</p>
              {:else}
                <p>{t("differences.not_judged")}</p>
              {/if}
            </section>
          {/each}
        </li>
      {/each}
    </ol>
    {#if next !== null}
      <button type="button" class="button more" disabled={desk.isBusy} onclick={() => load(next)}>
        {t("differences.more")}
      </button>
    {/if}
  {:else if isLoaded}
    <div class="card">
      {#if labeled > 0}
        <h2>{t("differences.none")}</h2>
        <p>{t("differences.none.why", { count: labeled })}</p>
      {:else}
        <h2>{t("differences.early")}</h2>
        <p>{t("differences.early.why")}</p>
      {/if}
    </div>
  {:else if desk.isBusy}
    <p class="muted">{t("page.loading")}</p>
  {:else}
    <button type="button" class="button more" onclick={start}>{t("page.retry")}</button>
  {/if}
</div>

<Bar {desk} />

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
    font: var(--font-title-card);
  }

  h3 {
    font: var(--font-label);
  }

  ol {
    display: flex;
    flex-direction: column;
    gap: var(--space-gutter);
  }

  li,
  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    font: var(--font-body-sm);
  }

  .what {
    overflow-wrap: anywhere;
  }

  .pills,
  .buttons {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .preview {
    overflow-wrap: anywhere;
  }

  .scroll {
    border: 1px solid var(--color-line);
    border-radius: var(--radius-lg);
    overflow-x: auto;
  }

  table {
    inline-size: 100%;
    border-collapse: collapse;
    font: var(--font-table-compact);
  }

  th,
  td {
    padding: var(--space-table-row-y-compact) var(--space-3);
    text-align: start;
    vertical-align: top;
  }

  tr:not(:first-child) td {
    border-block-start: 1px solid var(--color-line);
  }

  th {
    color: var(--color-muted);
    font: var(--font-group-label);
  }

  .number {
    text-align: end;
    white-space: nowrap;
  }

  .detail {
    display: block;
    font: var(--font-meta);
  }

  .more {
    align-self: start;
  }

  @media (max-width: 767px) {
    .view {
      padding-inline: var(--space-phone-margin);
    }
  }
</style>
