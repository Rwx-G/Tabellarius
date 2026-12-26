<script lang="ts">
  import type { Label } from "./api.ts";
  import type { Desk } from "./desk.svelte.ts";
  import { type Key, labelName, t } from "./text.ts";

  const { desk }: { desk: Desk } = $props();
  const id = $props.id();

  const CHANGE: Record<Label, Key> = { spam: "label.to_spam", wanted: "label.to_wanted" };
</script>

<section class="card" aria-labelledby={id}>
  <h2 {id}>{t("conflict.title")}</h2>
  <p>{t("conflict.why")}</p>
  <ul>
    {#each desk.conflicts as one (one.message)}
      <li>
        <span class="subject">{one.subject}</span>
        <span class="pill is-info">{labelName(one.label)}</span>
        {#if one.wanted}
          <button
            type="button"
            class="button is-small"
            aria-label={t("conflict.change", { change: t(CHANGE[one.wanted]), subject: one.subject })}
            onclick={() => desk.overrules(one)}
          >
            {t(CHANGE[one.wanted])}
          </button>
        {/if}
      </li>
    {/each}
  </ul>
  <button type="button" class="button is-small" onclick={() => desk.seen()}>
    {t("conflict.close")}
  </button>
</section>

<style>
  .card {
    margin: var(--space-3) var(--space-6) 0;
  }

  ul {
    margin: 0;
    padding: 0;
    max-block-size: 30dvh;
    overflow-y: auto;
    list-style: none;
  }

  li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1) var(--space-3);
    padding-block: var(--space-1);
  }

  .subject {
    flex: 1;
    min-inline-size: 0;
    overflow-wrap: anywhere;
  }

  @media (max-width: 767px) {
    .card {
      margin-inline: var(--space-phone-margin);
    }

    .subject {
      flex-basis: 100%;
    }
  }
</style>
