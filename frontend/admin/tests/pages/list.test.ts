/** What a click does in the list of a week. */
import { expect, test } from "vitest";
import { focused, open, said } from "./browser.ts";
import { Server, WEEKS } from "./server.ts";

test("the button labels the rows of the screen, as they are ticked by then", async () => {
  const server = new Server();
  const page = await open(server, "list");
  // The whole row is the label of its box.
  for (const words of ["Words of 11", "Words of 12", "Words of 11"]) {
    await page.getByText(words, { exact: true }).click();
  }
  const boxes = page.getByRole("listitem").getByRole("checkbox");
  expect(await boxes.evaluateAll((all: HTMLInputElement[]) => all.map((box) => box.checked))).toEqual(
    [false, true, false],
  );
  await page.getByRole("button", { name: "Label 1 spam and 2 wanted" }).click();
  await said(page, "3 messages labelled.");
  expect(server.askedOf("POST labels")).toEqual([
    {
      labels: [
        { message: "11", before: null, label: "wanted" },
        { message: "12", before: null, label: "spam" },
        { message: "13", before: null, label: "wanted" },
      ],
    },
  ]);
  // The other week is what is left.
  await page.getByText("Words of 21", { exact: true }).waitFor();
  await focused(page, "From a list");
  await page.getByRole("button", { name: "Undo" }).click();
  await page.getByText("Words of 12", { exact: true }).waitFor();
  expect(await page.getByRole("checkbox", { checked: true }).count()).toBe(0);
});

test("a tick that comes while labels are given is not taken, and the page says so", async () => {
  const server = new Server();
  const page = await open(server, "list");
  let answers = () => {};
  const held = new Promise<void>((done) => (answers = done));
  server.instead.set("POST labels", async () => {
    await held;
    return { status: 500 };
  });
  await page.getByRole("button", { name: "Label 0 spam and 3 wanted" }).click();
  const box = page.getByRole("checkbox").first();
  await expect.poll(() => box.getAttribute("aria-disabled")).toBe("true");
  // A pointer presses it all the same, which Playwright would wait for.
  await box.click({ force: true });
  expect(await box.isChecked()).toBe(false);
  expect(await page.getByLabel("Week of").isDisabled()).toBe(true);
  await said(page, "That was not taken");
  answers();
  await page.getByText("Not saved: 0 spam and 3 wanted.").waitFor();
  await box.click();
  await page.getByText("Not saved: 1 spam and 2 wanted.").waitFor();
});

test("another week is shown once its list came, and not before", async () => {
  const server = new Server();
  const page = await open(server, "list");
  const weeks = page.getByLabel("Week of");
  server.instead.set("POST week", () => ({ status: 500 }));
  await weeks.selectOption({ index: 1 });
  await page.getByRole("alert").waitFor();
  // The rows are still of the first one, and so is what is chosen.
  await expect.poll(() => weeks.inputValue()).toBe(await weeks.locator("option").first().getAttribute("value"));
  expect(await page.getByText("Words of 11", { exact: true }).isVisible()).toBe(true);
  server.instead.clear();
  await weeks.selectOption({ index: 1 });
  await page.getByText("Words of 21", { exact: true }).waitFor();
  expect(server.askedOf("POST week").at(-1)).toEqual({ week_unix_ms: WEEKS[1] });
  await page.getByRole("button", { name: "Label 0 spam and 1 wanted" }).waitFor();
});

test("a message is read over the list, and closed by its button or by Escape", async () => {
  const server = new Server();
  const page = await open(server, "list");
  const read = page.getByRole("button", { name: "Read the message: Subject 12" });
  const dialog = page.getByRole("dialog", { name: "Subject 12" });
  for (const close of [
    () => dialog.getByRole("button", { name: "Close" }).click(),
    () => page.keyboard.press("Escape"),
  ]) {
    await read.click();
    await dialog.waitFor();
    // Else the message has the keyboard, and Escape with it.
    await focused(page, "Subject 12");
    await close();
    await dialog.waitFor({ state: "detached" });
    await expect.poll(() => read.evaluate((it: Element) => it === document.activeElement)).toBe(true);
  }
});

test("the title of a message that is read is reached when it scrolls", async () => {
  const server = new Server();
  server.long.add("12");
  const page = await open(server, "list");
  await page.getByRole("button", { name: "Read the message: Subject 12" }).click();
  const title = page.getByRole("dialog").getByRole("heading");
  await expect.poll(() => title.getAttribute("tabindex")).toBe("0");
});

test("a row whose message left the sample goes when it is read, and its tick with it", async () => {
  const server = new Server();
  const page = await open(server, "list");
  await page.getByText("Words of 12", { exact: true }).click();
  await page.getByRole("button", { name: "Label 1 spam and 2 wanted" }).waitFor();
  server.gone.add("12");
  await page.getByRole("button", { name: "Read the message: Subject 12" }).click();
  await said(page, "1 message left the sample meanwhile");
  await page.getByRole("button", { name: "Label 0 spam and 2 wanted" }).waitFor();
  expect(await page.getByRole("dialog").count()).toBe(0);
});
