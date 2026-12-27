/** What a click and a key do where the messages come one by one. */
import { expect, test } from "vitest";
import { focused, open, said } from "./browser.ts";
import { Server } from "./server.ts";

const change = (message: string, before: string | null, label: string | null) => ({
  labels: [{ message, before, label }],
});

test("each button gives its label to the message on the screen, and shows the next one", async () => {
  const server = new Server();
  const page = await open(server);
  await page.getByRole("button", { name: "Spam" }).click();
  await focused(page, "Subject 2");
  await page.getByRole("button", { name: "Wanted" }).click();
  await focused(page, "Subject 3");
  expect(server.askedOf("POST labels")).toEqual([
    change("1", null, "spam"),
    change("2", null, "wanted"),
  ]);
  expect(await page.locator("header .progress p").innerText()).toBe(
    "5 of 300 labelled, 3 of 50 spam",
  );
  // The label is seen beside the message once it is taken back to it.
  await page.getByRole("button", { name: "Undo" }).click();
  await focused(page, "Subject 2");
  expect(server.askedOf("POST labels").at(-1)).toEqual(change("2", "wanted", null));
});

test("a skip labels nothing, and the message comes back at the end", async () => {
  const server = new Server();
  const page = await open(server);
  for (const next of ["Subject 2", "Subject 3", "Subject 1"]) {
    await page.getByRole("button", { name: "Skip" }).click();
    await focused(page, next);
  }
  expect(server.askedOf("POST labels")).toEqual([]);
  expect(server.askedOf("POST next")).toEqual([null, "1", "2", "3"].map((after) => ({ after })));
});

test("a key that is held down labels one message", async () => {
  const server = new Server();
  const page = await open(server);
  await page.keyboard.down("s");
  await focused(page, "Subject 2");
  // Playwright says that it repeats when a key goes down that is down.
  await page.keyboard.down("s");
  await page.keyboard.up("s");
  await page.keyboard.press("w");
  await focused(page, "Subject 3");
  expect(server.askedOf("POST labels")).toEqual([
    change("1", null, "spam"),
    change("2", null, "wanted"),
  ]);
});

test("the switch takes the letters away, and leaves the buttons and Control+Z", async () => {
  const server = new Server();
  const page = await open(server);
  const letters = page.getByRole("switch", { name: "Letter keys" });
  const spam = page.getByRole("button", { name: "Spam" });
  expect(await spam.getAttribute("aria-keyshortcuts")).toBe("S");
  expect(await page.locator("kbd").allInnerTexts()).toEqual(["S", "W", "K"]);
  await letters.click();
  expect(await letters.isChecked()).toBe(false);
  expect(await spam.getAttribute("aria-keyshortcuts")).toBe(null);
  expect(await page.locator("kbd").count()).toBe(0);
  await page.keyboard.press("w");
  await spam.click();
  await focused(page, "Subject 2");
  await page.keyboard.press("z");
  await page.keyboard.press("Control+z");
  await focused(page, "Subject 1");
  expect(server.askedOf("POST labels")).toEqual([
    change("1", null, "spam"),
    change("1", "spam", null),
  ]);
  await letters.click();
  await page.keyboard.press("w");
  await focused(page, "Subject 2");
});

test("a label of another window is shown, and replaced by a second click alone", async () => {
  const server = new Server();
  const page = await open(server);
  server.labels.set("1", "wanted");
  const spam = page.getByRole("button", { name: "Spam" });
  await spam.click();
  await said(page, "Another window labelled that message: Wanted.");
  await focused(page, "Subject 1");
  expect(await page.locator("main .pill").allInnerTexts()).toEqual(["Wanted"]);
  await spam.click();
  await focused(page, "Subject 2");
  expect(server.askedOf("POST labels").at(-1)).toEqual(change("1", "wanted", "spam"));
});

test("a message that left the sample makes room for the next one", async () => {
  const server = new Server();
  const page = await open(server);
  // It goes between the answer that names it and the one that has it.
  server.instead.set("POST message", () => {
    server.gone.add("2");
    server.instead.delete("POST message");
    return { status: 404, body: { code: "message_gone" } };
  });
  await page.getByRole("button", { name: "Spam" }).click();
  await focused(page, "Subject 3");
  await said(page, "That message left the sample");
});

test("the keyboard comes back to a subject that scrolls, and to no other one", async () => {
  const server = new Server();
  server.long.add("2");
  const page = await open(server);
  const heading = page.locator("main h2");
  /** Whether Tab leads to the heading, and shows that it did, from what is before it. */
  const reaches = async () => {
    await page.getByRole("link", { name: "Report" }).focus();
    await page.keyboard.press("Tab");
    return heading.evaluate(
      (it: Element) => it === document.activeElement && getComputedStyle(it).outlineStyle !== "none",
    );
  };
  expect(await reaches()).toBe(false);
  await page.getByRole("button", { name: "Wanted" }).click();
  await page.locator("h2:focus").filter({ hasText: "Subject 2 subject" }).waitFor();
  await expect.poll(reaches).toBe(true);
  await page.keyboard.press("End");
  await expect.poll(() => heading.evaluate((it: Element) => it.scrollTop)).toBeGreaterThan(0);
  await page.getByRole("button", { name: "Wanted" }).click();
  await focused(page, "Subject 3");
  await expect.poll(reaches).toBe(false);
});

test("the end of the queue leads to what is left to do", async () => {
  const server = new Server();
  server.queue = ["1"];
  const page = await open(server);
  await page.keyboard.press("w");
  await focused(page, "The queue is empty");
  expect(await page.getByRole("group", { name: "Label this message" }).count()).toBe(0);
  await page.getByRole("link", { name: "Label from a list" }).click();
  await focused(page, "From a list");
});

test("a message that did not come is asked for again by its button", async () => {
  const server = new Server();
  const page = await open(server);
  server.instead.set("POST next", () => ({ status: 500, body: { detail: "no log" } }));
  // Loaded anew, the page has no message to fall back on.
  await page.reload();
  await page.getByRole("alert").filter({ hasText: "The server refused: no log" }).waitFor();
  server.instead.clear();
  await page.getByRole("button", { name: "Try again" }).click();
  await focused(page, "Subject 1");
  expect(await page.getByRole("alert").count()).toBe(0);
});
