/** Opens the pages in a browser, in front of a server of the test. */
import { createRequire } from "node:module";
import { afterAll, beforeAll, expect, inject, onTestFinished } from "vitest";
import type { View } from "../../src/address.ts";
import { CONTENT_HOST, type Server } from "./server.ts";

// Playwright is of the image of the browsers, and no package of this workspace.
const { chromium } = createRequire("/browser/")("playwright");

let browser: Awaited<ReturnType<typeof chromium.launch>>;
beforeAll(async () => {
  browser = await chromium.launch();
});
afterAll(() => browser.close());

/** Opens `view` as whoever has a link does, and gives the page. */
export async function open(server: Server, view: View = "queue") {
  const context = await browser.newContext({ locale: "en-GB", timezoneId: "UTC" });
  const page = await context.newPage();
  page.setDefaultTimeout(inject("waitMs"));
  const errors: unknown[] = [];
  page.on("pageerror", (error: unknown) => errors.push(error));
  onTestFinished(async () => {
    await context.close();
    expect(errors).toEqual([]);
  });
  await page.route(`${CONTENT_HOST}/**`, (route) =>
    route.fulfill({ contentType: "text/html", body: "<p>The text of the message.</p>" }),
  );
  await page.route("**/shadow/*", async (route) => {
    const request = route.request();
    const name = new URL(request.url()).pathname.replace("/shadow/", "");
    const { status = 200, body } = await server.answer(
      `${request.method()} ${name}`,
      request.postDataJSON(),
    );
    // A page that is closed meanwhile wants no answer.
    await route.fulfill({ status, json: body }).catch(() => {});
  });
  await page.goto(new URL("/shadow#a-token", inject("origin")).href);
  await page.getByRole("heading", { level: 2, name: "Subject 1", exact: true }).waitFor();
  if (view !== "queue") {
    await page.evaluate((hash: string) => (location.hash = hash), `#/${view}`);
    await page.locator("main [aria-busy=false] li").first().waitFor();
  }
  return page;
}

type Page = Awaited<ReturnType<typeof open>>;

/** Until the page says `text` in its status line. */
export const said = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: text }).waitFor();

/** Until the heading `text` has the focus, and not a link of the same name. */
export const focused = (page: Page, text: string) =>
  page.locator(":is(h1, h2):focus").and(page.getByText(text, { exact: true })).waitFor();
