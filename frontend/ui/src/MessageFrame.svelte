<script lang="ts">
  import { hasCome } from "./frame.ts";

  interface Props {
    /**
     * The address of the text of the message, on the Content origin. Its answer
     * lets this origin see when it came.
     */
    url: string;
    /** What names the frame, such as `Message from Prize Desk`. */
    title: string;
    /** Called when the keyboard goes to the message, and when it comes back. */
    onkeyboard?: (isInside: boolean) => void;
    /** Called when the message did not come in time. */
    onlate?: () => void;
  }

  /** How long a message has to come, before the page says what to check. */
  const LATE_MS = 6_000;

  const { url, title, onkeyboard, onlate }: Props = $props();
  let frame: HTMLIFrameElement | undefined = $state();

  // A page hears no key of a frame of another origin: all it sees is that the
  // keyboard left, and where to.
  const left = () => {
    setTimeout(() => {
      if (document.activeElement === frame) onkeyboard?.(true);
    });
  };
  // What was pressed on the page has the focus by then.
  const back = () => setTimeout(() => onkeyboard?.(false));

  const watched = (element: HTMLIFrameElement) => {
    const late = setTimeout(() => onlate?.(), LATE_MS);
    const loads = new PerformanceObserver((seen) => {
      if (hasCome(seen.getEntriesByName(element.src))) clearTimeout(late);
    });
    loads.observe({ type: "resource" });
    return () => {
      clearTimeout(late);
      loads.disconnect();
    };
  };
</script>

<svelte:window onblur={left} onfocus={back} />

<!-- Another frame for another message, or each would be a step of the history. -->
{#key url}
  <iframe
    bind:this={frame}
    {@attach watched}
    src={url}
    {title}
    sandbox="allow-popups allow-popups-to-escape-sandbox"
    referrerpolicy="no-referrer"
  ></iframe>
{/key}

<style>
  /* A message is dark on light in either theme, and has no margin of its own. */
  iframe {
    display: block;
    color-scheme: light;
    padding: var(--space-3) var(--space-4);
    flex: 1;
    box-sizing: border-box;
    inline-size: 100%;
    min-block-size: 0;
    border: 1px solid var(--color-line);
    border-radius: var(--radius-xl);
    background: var(--color-surface);
  }

  iframe:focus-visible {
    outline: var(--focus-ring-outline);
  }
</style>
