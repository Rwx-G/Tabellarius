<script lang="ts">
  import { MessageFrame, scrolls } from "@tabellarius/ui";
  import type { Message } from "./api.ts";
  import { correspondent, otherSender, senderOf, t, time } from "./text.ts";

  interface Props {
    message: Message;
    onkeyboard?: (isInside: boolean) => void;
  }

  const { message, onkeyboard }: Props = $props();
  const from = $derived(message.from.map(correspondent).filter(Boolean));
  const sender = $derived(otherSender(message));
  // It stays for the messages that follow: the same is to be checked for them.
  let isLate = $state(false);
</script>

<div class="letter">
  <dl>
    <dt>{t("message.from")}</dt>
    <dd class="capped" {@attach scrolls}>{from.join(", ") || t("message.no_sender")}</dd>
    {#if sender}
      <dt>{t("message.sent_from")}</dt>
      <dd class="capped" {@attach scrolls}>{sender}</dd>
    {/if}
    <dt>{t("message.to")}</dt>
    <dd class="capped" {@attach scrolls}>{message.recipients.join(", ")}</dd>
    <dt>{t("message.received")}</dt>
    <dd>{time(message.received_at_unix_ms)}</dd>
    {#if message.files.length > 0}
      <dt>{t("message.files")}</dt>
      <dd class="capped" {@attach scrolls}>
        <ul class="files">
          {#each message.files as { name, media_type: type }, at (at)}
            <li>{name ?? t("message.file.unnamed", { type })}</li>
          {/each}
        </ul>
      </dd>
    {/if}
    {#if message.preview}
      <dt>{t("message.first_words")}</dt>
      <dd class="preview">{message.preview}</dd>
    {/if}
  </dl>
  <div class="frame">
    <MessageFrame
      url={message.frame}
      title={t("message.frame", { sender: senderOf(message) })}
      onlate={() => (isLate = true)}
      {...onkeyboard && { onkeyboard }}
    />
  </div>
  <details bind:open={isLate}>
    <summary>{t("message.late")}</summary>
    <p>{t("message.late.why")}</p>
  </details>
</div>

<style>
  .letter {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-3);
    min-block-size: 0;
  }

  dl {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-4);
    font: var(--font-body-sm);
  }

  dt {
    color: var(--color-muted);
  }

  dd {
    overflow-wrap: anywhere;
  }

  /* Whoever wrote the message says how long they are: the text has to be in sight. */
  .capped {
    max-block-size: 3lh;
    overflow-y: auto;
  }

  @media (max-width: 767px) {
    .capped {
      max-block-size: 2lh;
    }
  }

  .preview {
    display: -webkit-box;
    overflow: hidden;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
  }

  .files {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) var(--space-2);
  }

  .files li {
    padding-inline: var(--space-2);
    border: 1px solid var(--color-line);
    border-radius: var(--radius-full);
    font: var(--font-chip);
    line-height: inherit;
  }

  .frame {
    display: flex;
    flex: 1;
    min-block-size: 50dvh;
  }

  details {
    color: var(--color-muted);
    font: var(--font-meta);
  }

  summary {
    min-block-size: var(--space-target-min);
    inline-size: fit-content;
    cursor: pointer;
  }

  @media (min-width: 768px) and (min-height: 600px) {
    .frame {
      min-block-size: 20dvh;
    }
  }
</style>
