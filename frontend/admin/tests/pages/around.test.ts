/** What a click does in the differences, the report, and what is around every view. */
import { expect, test } from "vitest";
import { focused, open, said } from "./browser.ts";
import { Server } from "./server.ts";

test("a link opens its view, and the first one of the page leads past the others", async () => {
  const server = new Server();
  const page = await open(server);
  const current = page.locator("nav a[aria-current=page]");
  expect(await current.innerText()).toBe("One by one");
  await page.getByRole("link", { name: "Report" }).click();
  await focused(page, "Report");
  expect(await current.innerText()).toBe("Report");
  expect(await page.title()).toBe("Report - Shadow sample - Tabellarius");
  await page.getByRole("link", { name: "From a list" }).click();
  await focused(page, "From a list");
  const skip = page.getByRole("link", { name: "Skip to the content" });
  await skip.focus();
  await page.keyboard.press("Enter");
  await focused(page, "From a list");
});

test("a label is changed where it differs, and changed back", async () => {
  const server = new Server();
  const page = await open(server, "differences");
  const first = page.getByRole("listitem").filter({ hasText: "Subject 31" });
  await first.getByRole("button", { name: "Change to wanted" }).click();
  await first.getByText("You: Wanted").waitFor();
  await first.getByRole("button", { name: "Change to spam" }).waitFor();
  await page.getByRole("button", { name: "Undo" }).click();
  await first.getByText("You: Spam").waitFor();
  expect(server.askedOf("POST labels")).toEqual([
    { labels: [{ message: "31", before: "spam", label: "wanted" }] },
    { labels: [{ message: "31", before: "wanted", label: "spam" }] },
  ]);
  // One that left the sample meanwhile goes from the page.
  server.gone.add("31");
  await first.getByRole("button", { name: "Change to wanted" }).click();
  await first.waitFor({ state: "detached" });
  await page.getByRole("heading", { name: "Subject 32" }).waitFor();
});

test("a message is read among the differences, one at a time, and hidden again", async () => {
  const server = new Server();
  const page = await open(server, "differences");
  const [first, second] = ["Subject 31", "Subject 32"].map((hasText) =>
    page.getByRole("listitem").filter({ hasText }),
  );
  const expanded = () =>
    page
      .locator("main [aria-expanded]")
      .evaluateAll((all: Element[]) => all.map((it) => it.getAttribute("aria-expanded")));
  await first.getByRole("button", { name: "Read the message" }).click();
  await first.locator("iframe").waitFor();
  expect(await expanded()).toEqual(["true", "false"]);
  await second.getByRole("button", { name: "Read the message" }).click();
  await second.locator("iframe").waitFor();
  expect(await expanded()).toEqual(["false", "true"]);
  await second.getByRole("button", { name: "Hide the message" }).click();
  await expect.poll(() => page.locator("iframe").count()).toBe(0);
});

test("more differences come after those that are there, until there are none", async () => {
  const server = new Server();
  const page = await open(server, "differences");
  const more = page.getByRole("button", { name: "Show more" });
  await more.click();
  await page.getByRole("heading", { name: "Subject 33" }).waitFor();
  expect(await page.getByRole("heading", { level: 2 }).allInnerTexts()).toEqual([
    "Subject 31",
    "Subject 32",
    "Subject 33",
  ]);
  expect(await more.count()).toBe(0);
  expect(server.askedOf("POST differences")).toEqual([{ after: null }, { after: "1" }]);
});

test("the report is asked for again by its button, and once a label is taken back", async () => {
  const server = new Server();
  const page = await open(server);
  await page.keyboard.press("s");
  await focused(page, "Subject 2");
  server.instead.set("POST report", () => ({ status: 500 }));
  await page.getByRole("link", { name: "Report" }).click();
  const again = page.getByRole("button", { name: "Try again" });
  await again.waitFor();
  server.instead.clear();
  await again.click();
  await page.getByRole("heading", { name: /^That the filter may be/ }).waitFor();
  // What is taken back is of the queue, and is shown there.
  await page.getByRole("button", { name: "Undo" }).click();
  await focused(page, "Subject 1");
  expect(new URL(page.url()).hash).toBe("#/queue");
});

test("what is not saved is dropped when that is asked, and holds the page until then", async () => {
  const server = new Server();
  const page = await open(server);
  server.instead.set("POST labels", () => ({ status: 500 }));
  await page.getByRole("button", { name: "Spam" }).click();
  await page.getByText("Not saved: 1 spam and 0 wanted.").waitFor();
  /** Whether the browser asks before it leaves the page, which it does not. */
  const asks = () =>
    page.evaluate(() => {
      const event = new Event("beforeunload", { cancelable: true });
      window.dispatchEvent(event);
      return event.defaultPrevented;
    });
  expect(await asks()).toBe(true);
  await page.getByRole("button", { name: "Drop it" }).click();
  expect(await page.getByText("Not saved").count()).toBe(0);
  expect(await asks()).toBe(false);
  expect(server.askedOf("POST labels").length).toBe(1);
});

test("labels of another window are named, and changed or left as they are", async () => {
  const server = new Server();
  const page = await open(server, "list");
  server.labels.set("11", "spam").set("12", "spam");
  await page.getByRole("button", { name: "Label 0 spam and 3 wanted" }).click();
  const others = page.getByRole("region", { name: "Labelled in another window" });
  await others.getByRole("button", { name: "Change to wanted: Subject 11" }).click();
  await said(page, "1 message labelled.");
  await expect.poll(() => others.getByRole("listitem").count()).toBe(1);
  expect(server.askedOf("POST labels").at(-1)).toEqual({
    labels: [{ message: "11", before: "spam", label: "wanted" }],
  });
  await others.getByRole("button", { name: "Leave them so" }).click();
  await others.waitFor({ state: "detached" });
  expect(server.labels.get("12")).toBe("spam");
});

test("whoever answers the warning stays signed in, by the button or by Escape", async () => {
  const server = new Server();
  const page = await open(server);
  const dialog = page.getByRole("dialog", { name: "Your session ends soon" });
  for (const answer of [
    () => dialog.getByRole("button", { name: "Stay signed in" }).click(),
    () => page.keyboard.press("Escape"),
  ]) {
    server.left.idle = 1;
    await page.reload();
    await dialog.waitFor();
    server.asked = [];
    // A letter is no answer, and labels nothing under the warning.
    await page.keyboard.press("s");
    server.left.idle = 15;
    await answer();
    await dialog.waitFor({ state: "detached" });
    await expect.poll(() => server.asked.map(({ route }) => route)).toEqual(["POST activity"]);
  }
});

test("the end that nothing puts off is said once, and its button asks nothing", async () => {
  const server = new Server();
  const page = await open(server);
  server.left.all = 1;
  await page.reload();
  const dialog = page.getByRole("dialog", { name: "Your session ends soon" });
  await dialog.getByText(/^This session has lasted as long as one may/).waitFor();
  server.asked = [];
  await dialog.getByRole("button", { name: "Close" }).click();
  await dialog.waitFor({ state: "detached" });
  // Whatever the button asks for comes before what is asked after it.
  await page.evaluate(() => fetch("/shadow/weeks"));
  expect(server.asked.map(({ route }) => route)).toEqual(["GET weeks"]);
});

test("the page is opened by its button once the server is back", async () => {
  const server = new Server();
  const page = await open(server);
  server.instead.set("GET session", () => ({ status: 500 }));
  await page.reload();
  await focused(page, "The server did not answer");
  server.instead.clear();
  await page.getByRole("button", { name: "Try again" }).click();
  await focused(page, "Subject 1");
});
