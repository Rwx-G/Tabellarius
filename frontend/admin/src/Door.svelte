<script lang="ts">
  import type { Door } from "./desk.svelte.ts";
  import mark from "./mark.svg";
  import { type Key, t } from "./text.ts";

  interface Props {
    door: Exclude<Door, "none">;
    /** What became of the labels, in sentences. */
    labels?: string[];
    onretry: () => void;
  }

  /** The commands are of the server: they are no text to translate. */
  const LABEL = "tabellarius admin shadow label";
  const REPORT = "tabellarius admin shadow report";

  interface Said {
    title: Key;
    why?: Key;
    command?: string;
    /** The word on the button that goes on. */
    button?: Key;
  }
  const SAID: Record<Props["door"], Said> = {
    opening: { title: "door.opening" },
    outside: { title: "door.outside", why: "door.outside.why", button: "door.outside.open" },
    refused: { title: "door.refused", why: "door.refused.why", command: LABEL },
    signed_out: { title: "door.signed_out", why: "door.signed_out.why", command: LABEL, button: "page.retry" },
    no_link: { title: "door.no_link", why: "door.no_link.why", command: LABEL },
    no_cookie: { title: "door.no_cookie", why: "door.no_cookie.why", command: LABEL },
    unreachable: { title: "door.unreachable", why: "door.unreachable.why", button: "page.retry" },
    mode_ended: { title: "door.mode_ended", why: "door.mode_ended.why", command: REPORT },
  };

  const { door, labels = [], onretry }: Props = $props();
  const said = $derived(SAID[door]);

  const focused = (heading: HTMLElement) => heading.focus();
</script>

<main>
  <div class="card">
    <div class="brand">
      <img src={mark} alt="" />
      <span>{t("page.wordmark")}</span>
    </div>
    {#key door}
      <h1 tabindex="-1" {@attach focused}>{t(said.title)}</h1>
    {/key}
    {#each labels as sentence (sentence)}<p>{sentence}</p>{/each}
    {#if said.why}
      <p>{t(said.why)}</p>
    {:else}
      <p class="muted">{t("page.loading")}</p>
    {/if}
    {#if said.command}
      <div class="command">
        <p class="muted">{t("door.command")}</p>
        <code>{said.command}</code>
      </div>
    {/if}
    {#if said.button}
      <button type="button" class="button is-primary" onclick={onretry}>{t(said.button)}</button>
    {/if}
  </div>
</main>

<style>
  main {
    display: grid;
    box-sizing: border-box;
    min-block-size: 100dvh;
    padding: var(--space-phone-margin);
    place-items: center;
  }

  .card {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    inline-size: 100%;
    max-inline-size: var(--space-auth-card-max);
    padding: var(--space-7) var(--space-6);
  }

  .brand {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--brand-lockup-gap);
    color: var(--color-heading);
    font: var(--font-wordmark);
    letter-spacing: var(--tracking-wordmark);
  }

  .brand img {
    inline-size: var(--brand-lockup-mark-auth);
    block-size: var(--brand-lockup-mark-auth);
  }

  h1 {
    font: var(--font-title-empty);
    text-align: center;
  }

  .command {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
</style>
