// Labels the sample of the Shadow mode in three browsers, by the keyboard alone,
// through the ssh command that the server prints, then behind a proxy with a
// certificate, takes a picture of each view and has axe look for what keeps
// somebody from using it.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createRequire } from "node:module";
import { connect } from "node:net";
import { chromium, firefox, webkit } from "playwright";
import { startTheWorld } from "./network.mjs";

const SITE = process.env.TABELLARIUS_E2E_ADDRESS;
const WEB_HOST = "mx.test";
const CONTENT_HOST = "content.mx.test";
const ADMIN_HOST = "admin.mx.test";
const PROXY_PORT = 8443;
/** How many messages are labelled, and taken back: what an undo reaches. */
const LABELS = 20;
const PICTURES = "/tmp/pictures";
const SETTINGS = {
  ignoreHTTPSErrors: true,
  locale: "en-GB",
  // Else a colour is looked at on its way to another one.
  reducedMotion: "reduce",
  timezoneId: "UTC",
};
const THEMES = ["light", "dark"];
const AXE = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
/** What WCAG 2.2 asks for at A and AA, by the names axe has for it. */
const WCAG = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"];

const site = async (path) => {
  const answer = await fetch(`http://${SITE}:8080/${path}`);
  assert.equal(answer.status, 200);
  return answer.text();
};
const expected = [
  `${SITE}:22`,
  `${SITE}:443`,
  `${SITE}:8080`,
  "127.0.0.1:8725",
  `127.0.0.1:${PROXY_PORT}`,
];
const ours = { [WEB_HOST]: SITE, [CONTENT_HOST]: SITE, [ADMIN_HOST]: "127.0.0.1" };
const asked = await startTheWorld(ours, new Map(), expected);

/**
 * Runs the ssh command of `printed`, as whoever reads it would. No port of the
 * computer of the browser is one that takes root to bind.
 */
async function openTheTunnel(printed) {
  const command = /^ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L 127\.0\.0\.1:(\d+):127\.0\.0\.1:(\d+) <user>@mx\.test$/m.exec(printed);
  assert(command, `no command: ${printed}`);
  const [line, port, there] = command;
  assert(Number(there) < 1024 && Number(port) >= 1024, line);
  const [, ...words] = line.replace("<user>", "reader").split(" ");
  const tunnel = spawn("ssh", words, { stdio: "inherit" });
  const deadline = Date.now() + 20_000;
  const isOpen = () =>
    new Promise((done) => {
      const socket = connect(Number(port), "127.0.0.1");
      socket.on("connect", () => done(true)).on("error", () => done(false));
      socket.on("connect", () => socket.destroy());
    });
  while (!(await isOpen())) {
    assert(Date.now() < deadline && tunnel.exitCode === null, "the tunnel does not open");
    await new Promise((done) => setTimeout(done, 200));
  }
  return tunnel;
}

const linkIn = (printed) => {
  const link = printed.split("\n").find((line) => /^https?:\/\/\S+\/shadow#\S+$/.test(line));
  assert(link, `no link: ${printed}`);
  return link;
};

/** Goes to a view, unless it is there: a browser may load the page anew then. */
async function goTo(page, view) {
  const url = new URL(`#/${view}`, page.url()).href;
  if (page.url() !== url) await page.goto(url);
}

const progressOf = (page) => page.locator("header .progress p").innerText();
const said = (page, text) => page.getByRole("status").filter({ hasText: text }).waitFor();

/** What axe found: all of it is said at the end, for one run to tell everything. */
const barriers = [];

/** Has axe look for what is against WCAG 2.2 AA in what is on the screen. */
async function checkAccess(engine, page, what) {
  // The policy of the page lets no script in, and says nothing of this one.
  await page.evaluate(AXE);
  const { failed, passed } = await page.evaluate(async (values) => {
    const { violations, passes } = await window.axe.run(document, {
      runOnly: { type: "tag", values },
      // It is of WCAG 2.2, and off unless it is named.
      rules: { "target-size": { enabled: true } },
      // What is inside of the frame is of whoever wrote the message.
      iframes: false,
    });
    const failed = violations.flatMap(({ id, nodes }) =>
      nodes.map(({ target, failureSummary }) => `${id}: ${target}: ${failureSummary}`),
    );
    return { failed, passed: passes.map(({ id }) => id) };
  }, WCAG);
  barriers.push(...failed.map((one) => `${engine}: ${what}: ${one}`));
  for (const rule of ["color-contrast", "target-size"]) {
    assert(passed.includes(rule), `${engine}: ${what}: axe did not look at ${rule}`);
  }
}

/** Looks at what is on the screen in each theme, and takes a picture of the light one. */
async function look(engine, page, name) {
  for (const colorScheme of THEMES.toReversed()) {
    await page.emulateMedia({ colorScheme });
    await checkAccess(engine, page, `${name}, ${colorScheme}`);
  }
  await page.screenshot({ path: `${PICTURES}/${engine}-${name}.png` });
}

/** What is on the screen when a message is: its heading, which has the focus. */
async function message(page) {
  const heading = page.locator("h2:focus");
  await heading.waitFor();
  return heading.innerText();
}

/** Every sentence of the report of the command is on the page of the report. */
async function compareReports(engine, page) {
  const words = (text) => text.replace(/\s+/g, " ").trim();
  await goTo(page, "report");
  await page.getByRole("heading", { name: /^That the filter may be/ }).waitFor();
  const shown = words(await page.locator("main").innerText());
  const printed = (await site("report")).split("\n").map(words).filter(Boolean);
  assert(printed.length > 10, "the command reports");
  for (const line of printed) assert(shown.includes(line), `${engine}: "${line}" in "${shown}"`);
}

/** Labels, takes back and reads without a pointer. */
async function label(engine, page) {
  await message(page);
  const frame = page.frameLocator("iframe");
  await frame.getByText(/^Message number \d+\.$/).waitFor();
  assert.equal(await progressOf(page), "0 of 300 labelled, 0 of 50 spam");
  const read = [];
  for (let at = 1; at <= LABELS; at += 1) {
    const before = await page.locator("iframe").getAttribute("src");
    read.push(await message(page));
    await page.keyboard.press(at % 2 ? "s" : "w");
    const spam = Math.ceil(at / 2);
    await page.getByText(`${at} of 300 labelled, ${spam} of 50 spam`).waitFor();
    await page.locator(`iframe:not([src="${before}"])`).waitFor();
  }
  await message(page);
  await compareReports(engine, page);
  await goTo(page, "queue");
  await message(page);
  for (let at = LABELS - 1; at >= 0; at -= 1) {
    await page.keyboard.press(at % 2 ? "z" : "Control+z");
    await page.getByText(`${at} of 300 labelled,`).waitFor();
    await page.locator("[aria-busy=false] h2:focus").waitFor();
    assert.equal(await message(page), read[at], `${engine}: the message that was labelled`);
  }
  assert.equal(await page.getByRole("button", { name: "Undo" }).count(), 0);

  // A skip shows another one, and an undo brings it back.
  const first = await page.locator("iframe").getAttribute("src");
  await page.keyboard.press("k");
  await said(page, "Skipped");
  // While the next message is on its way, a key does nothing.
  await page.locator("[aria-busy=false] h2:focus").waitFor();
  await page.keyboard.press("z");
  await said(page, "Taken back.");
  await page.locator("[aria-busy=false] h2:focus").waitFor();
  assert.equal(await message(page), read[0]);
  assert(first);

  // The message takes the keyboard, and the page says so.
  await page.locator("iframe").click();
  await said(page, "The keyboard is in the message");
  await page.getByRole("button", { name: "Back to the labels" }).click();
  await message(page);

  // Without its letters, the page still has its buttons.
  await page.getByRole("switch", { name: "Letter keys" }).press("Space");
  await page.keyboard.press("s");
  await page.reload();
  await message(page);
  assert.equal(await progressOf(page), "0 of 300 labelled, 0 of 50 spam");
  const kept = await page.evaluate(() => ({ ...localStorage, ...sessionStorage }));
  assert.deepEqual(kept, { "tabellarius.letters": "off" });
  await page.getByRole("switch", { name: "Letter keys" }).press("Space");
}

/** The answer of the server to labels once its session is over. */
const isOver = (route) => route.fulfill({ status: 401, contentType: "application/json", body: "{}" });
const LABEL_REQUESTS = "**/shadow/labels";
/** Has the server do what it is asked, and nobody hear of it. */
const loseTheAnswer = async (route) => {
  await route.fetch();
  await route.abort();
};

/** A label is saved, or the page says that it is not and keeps it. */
async function loseLabels(engine, page) {
  await page.reload();
  const read = await message(page);
  await page.route(LABEL_REQUESTS, (route) => route.abort());
  await page.keyboard.press("s");
  await page.getByText("Perhaps not saved: 1 spam and 0 wanted.").waitFor();
  assert.equal(await message(page), read, `${engine}: the message stays`);
  await page.unroute(LABEL_REQUESTS);

  await page.route(LABEL_REQUESTS, isOver);
  await page.keyboard.press("s");
  await page.getByRole("heading", { name: "The session is over" }).waitFor();
  const door = await page.locator("main").innerText();
  // The first of the two may have come: no answer said that it did not.
  assert.match(door, /Perhaps not saved: 1 spam and 0 wanted\./);
  assert(!door.includes("Every label you gave is saved"), door);
  await look(engine, page, "session-over");
  await page.unroute(LABEL_REQUESTS);
  await page.getByRole("button", { name: "Try again" }).press("Enter");
  await message(page);
  assert.equal(await progressOf(page), "0 of 300 labelled, 0 of 50 spam");
  await look(engine, page, "not-saved");
  const kept = await page.locator("iframe").getAttribute("src");
  await page.getByRole("button", { name: "Do it now" }).press("Enter");
  await page.getByText("1 of 300 labelled, 1 of 50 spam").waitFor();
  await page.locator(`iframe:not([src="${kept}"])`).waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();
  assert.equal(await page.getByRole("button", { name: "Do it now" }).count(), 0);
  await page.keyboard.press("z");
  await page.getByText("0 of 300 labelled,").waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();

  // The label is saved and its answer lost: another one replaces it all the same.
  await page.route(LABEL_REQUESTS, loseTheAnswer, { times: 1 });
  await page.keyboard.press("s");
  await page.getByText("Perhaps not saved: 1 spam and 0 wanted.").waitFor();
  await page.keyboard.press("w");
  await page.getByText("1 of 300 labelled, 0 of 50 spam").waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();
  assert.equal(await page.getByText("Another window").count(), 0, engine);
  await page.keyboard.press("z");
  await page.getByText("0 of 300 labelled,").waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();

  // While the server is slow, the page says so, and that it took no key.
  let answers;
  const held = new Promise((done) => (answers = done));
  await page.route(LABEL_REQUESTS, async (route) => {
    await held;
    await route.continue();
  }, { times: 1 });
  await page.keyboard.press("s");
  await said(page, "The server is slow to answer.");
  await page.keyboard.press("w");
  await said(page, "That was not taken");
  await look(engine, page, "slow");
  answers();
  await page.getByText("1 of 300 labelled, 1 of 50 spam").waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();
  await page.keyboard.press("z");
  await page.getByText("0 of 300 labelled,").waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();

  // Another window gives another label: it stays, and is said.
  let shown;
  await page.route(LABEL_REQUESTS, async (route) => {
    const { labels } = route.request().postDataJSON();
    shown = labels[0].message;
    await route.continue({ postData: JSON.stringify({ labels: [{ ...labels[0], label: "wanted" }] }) });
  }, { times: 1 });
  await page.keyboard.press("s");
  await page.getByText("1 of 300 labelled, 0 of 50 spam").waitFor();
  await page.locator("[aria-busy=false] h2:focus").waitFor();
  await page.keyboard.press("z");
  await said(page, /^Another window labelled that message: Wanted\./);
  await takeBack(page, [{ message: shown, label: "wanted" }]);
  await page.reload();
  await message(page);
}

/** The page warns before the session ends. */
async function showTheWarning(engine, page) {
  const session = "**/shadow/session";
  await page.route(session, (route) => route.fulfill({ json: { idle_left_ms: 60_000, left_ms: 600_000 } }));
  await page.reload();
  const dialog = page.getByRole("dialog", { name: "Your session ends soon" });
  await dialog.waitFor();
  await look(engine, page, "warning");
  await page.unroute(session);
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "detached" });
}

/** However long what a message says of itself is, its text is in sight. */
async function showLongHeaders(engine, page) {
  await page.route("**/shadow/message", async (route) => {
    const answer = await route.fetch();
    const found = await answer.json();
    const [{ address }] = found.from;
    found.from = Array.from({ length: 219 }, (_, at) => ({ name: `Author ${at}`, address }));
    found.files = Array.from({ length: 150 }, (_, at) => ({ name: `file ${at}.pdf`, media_type: "" }));
    found.recipients = found.from.map((_, at) => `user${at}@example.org`);
    found.subject = "subject ".repeat(125);
    await route.fulfill({ response: answer, json: found });
  });
  for (const [width, height] of [[1280, 800], [320, 640]]) {
    await page.setViewportSize({ width, height });
    await page.reload();
    await message(page);
    const { y } = await page.locator("iframe").boundingBox();
    const bar = await page.getByRole("group", { name: "Label this message" }).boundingBox();
    assert(y + 40 < bar.y, `${engine}: the text is at ${y}, the buttons at ${bar.y}`);
    const reached = await page.locator("dd.capped[tabindex='0']").count();
    assert.equal(reached, 3, `${engine}: the keyboard scrolls the senders, recipients and files`);
    await look(engine, page, `long-headers-${width}`);
  }
  await page.unroute("**/shadow/message");
  // On a page zoomed in, the bar takes nothing from the message.
  await page.setViewportSize({ width: 640, height: 400 });
  await page.reload();
  await message(page);
  const { y } = await page.getByRole("group", { name: "Label this message" }).boundingBox();
  assert(y > 0, `${engine}: the buttons are at ${y}`);
  await look(engine, page, "queue-zoomed");
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.reload();
  await message(page);
}

/** When the content host is out of reach, the page says what to look at. */
async function loseTheContentHost(engine, page) {
  const why = page.getByText(/^It comes from the content host/);
  await page.waitForTimeout(8_000);
  assert(!(await why.isVisible()), `${engine}: the message is there`);
  await page.route(`https://${CONTENT_HOST}/**`, (route) => route.abort("connectionrefused"));
  await page.reload();
  await message(page);
  await why.waitFor({ timeout: 15_000 });
  await page.unroute(`https://${CONTENT_HOST}/**`);
  await page.reload();
  await message(page);
}

/** A link in a message can have the address of a view: it opens nothing by itself. */
async function openFromOutside(engine, context, link) {
  const page = await context.newPage();
  const requests = [];
  page.on("request", (request) => requests.push(new URL(request.url()).pathname));
  await page.goto(new URL("/shadow#/report", link).href);
  await page.getByRole("heading", { name: "Open the sample?" }).waitFor();
  await look(engine, page, "from-outside");
  const views = requests.filter((path) => path.startsWith("/shadow/"));
  assert.deepEqual(views, [], `${engine}: something was asked`);
  await page.getByRole("button", { name: "Open it" }).press("Enter");
  await page.getByRole("heading", { name: /^That the filter may be/ }).waitFor();
  await page.close();
}

/** Reads and labels what is in the queue as the page asks for it, and gives its labels. */
const labelTheQueue = (page) =>
  page.evaluate(async () => {
    const ask = async (path, body) => {
      const headers = { "Content-Type": "application/json", "Tabellarius-Request": "1" };
      const init = { method: "POST", headers, body: JSON.stringify(body) };
      const answer = await fetch(`/shadow/${path}`, init);
      if (!answer.ok) throw new Error(`${path}: ${answer.status}`);
      return answer.json();
    };
    const labeled = [];
    for (;;) {
      const { message } = await ask("next", {});
      if (message === null) return labeled;
      const { from } = await ask("message", { message });
      const isSpam = /prizes|secure-login|bulk/.test(from[0].address);
      const label = isSpam ? "spam" : "wanted";
      await ask("labels", { labels: [{ message, before: null, label }] });
      labeled.push({ message, label });
    }
  });

const takeBack = (page, labeled) =>
  page.evaluate(async (labeled) => {
    const headers = { "Content-Type": "application/json", "Tabellarius-Request": "1" };
    for (let at = 0; at < labeled.length; at += 50) {
      const some = labeled.slice(at, at + 50);
      const labels = some.map(({ message, label }) => ({ message, before: label, label: null }));
      const init = { method: "POST", headers, body: JSON.stringify({ labels }) };
      const answer = await fetch("/shadow/labels", init);
      if (!answer.ok) throw new Error(`labels: ${answer.status}`);
    }
  }, labeled);

/** The list waits for the queue: it would tell what the filter decided. */
async function checkThatTheListWaits(page) {
  await goTo(page, "list");
  await page.getByText(/^Messages of this week are still in the queue\./).waitFor();
  assert.equal(await page.getByRole("list", { name: "Messages" }).count(), 0);
}

/** Labels a page of a week from the list, and takes it back. */
async function labelFromTheList(engine, page) {
  await goTo(page, "report");
  await goTo(page, "list");
  const rows = page.getByRole("list", { name: "Messages" }).getByRole("listitem");
  await rows.first().waitFor();
  // The first week may have begun on a Sunday.
  await page.getByLabel("Week of").selectOption({ index: 1 });
  await page.locator("main [aria-busy=false] li").first().waitFor();
  const count = await rows.count();
  const before = (await progressOf(page)).match(/\d+/g).map(Number);
  assert(count > 20, `${engine}: ${count} messages in the list`);
  for (const at of [0, 1, 2]) await rows.nth(at).getByRole("checkbox").press("Space");
  await page.getByRole("button", { name: /^Read the message: / }).first().press("Enter");
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  await look(engine, page, "list-message");
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "detached" });
  // Ticks stay with their messages, wherever the page goes.
  await page.getByLabel("Week of").selectOption({ index: 0 });
  await page.locator("main [aria-busy=false]").waitFor();
  await goTo(page, "report");
  await goTo(page, "list");
  await rows.first().waitFor();
  await page.getByLabel("Week of").selectOption({ index: 1 });
  const button = page.getByRole("button", { name: `Label 3 spam and ${count - 3} wanted` });
  await button.press("Enter");
  await said(page, `${count} messages labelled.`);
  assert.match(await progressOf(page), new RegExp(`^${before[0] + count} of 300 labelled, ${before[2] + 3} of 50 spam$`));
  await page.locator("main [aria-busy=false]").waitFor();
  // The letters are for the page, and not for a message that is open over it.
  const labelled = await progressOf(page);
  await page.getByRole("button", { name: /^Read the message: / }).first().press("Enter");
  await dialog.waitFor();
  await page.keyboard.press("z");
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "detached" });
  assert.equal(await progressOf(page), labelled, `${engine}: a letter went through the dialog`);
  await page.keyboard.press("Control+z");
  await said(page, `${count} labels taken back.`);
}

/** The messages of the second week of the list, as another window sees them. */
const secondWeek = (page) =>
  page.evaluate(async () => {
    const { weeks } = await (await fetch("/shadow/weeks")).json();
    const headers = { "Content-Type": "application/json", "Tabellarius-Request": "1" };
    const body = JSON.stringify({ week_unix_ms: weeks[1].week_unix_ms });
    const list = await fetch("/shadow/week", { method: "POST", headers, body });
    return (await list.json()).messages;
  });

/** Gives a label as another window does. */
const labelElsewhere = (page, message, label) =>
  page.evaluate(async (change) => {
    const headers = { "Content-Type": "application/json", "Tabellarius-Request": "1" };
    const body = JSON.stringify({ labels: [change] });
    const answer = await fetch("/shadow/labels", { method: "POST", headers, body });
    if (!answer.ok) throw new Error(`labels: ${answer.status}`);
  }, { message, before: null, label });

/** What a list did not save is what is on the screen, and one button does it. */
async function loseTheList(engine, page) {
  const rows = page.getByRole("list", { name: "Messages" }).getByRole("listitem");
  await page.locator("main [aria-busy=false] li").first().waitFor();
  await page.getByLabel("Week of").selectOption({ index: 1 });
  await page.locator("main [aria-busy=false] li").first().waitFor();
  const messages = await secondWeek(page);
  const count = await rows.count();
  assert.equal(count, messages.length);
  await rows.nth(0).getByRole("checkbox").press("Space");
  await page.route(LABEL_REQUESTS, (route) => route.abort(), { times: 1 });
  const button = (spam) =>
    page.getByRole("button", { name: `Label ${spam} spam and ${count - spam} wanted` });
  await button(1).press("Enter");
  await page.getByText(`Perhaps not saved: 1 spam and ${count - 1} wanted.`).waitFor();
  await rows.nth(1).getByRole("checkbox").press("Space");
  await page.getByText(`Perhaps not saved: 2 spam and ${count - 2} wanted.`).waitFor();
  const again = page.getByRole("button", { name: "Do it now" });
  assert.equal(await again.count(), 0, `${engine}: one button`);
  for (const [width, height] of [[320, 640], [1280, 800]]) {
    await page.setViewportSize({ width, height });
    await look(engine, page, `list-not-saved-${width}`);
  }

  // A label of another window stays, and its message is named.
  const { message, subject } = messages[5];
  await labelElsewhere(page, message, "spam");
  // The rows go once they are saved, though what follows them does not come.
  await page.route("**/shadow/weeks", (route) => route.abort(), { times: 1 });
  await button(2).press("Enter");
  await said(page, /1 message got another label in another window/);
  await page.getByRole("button", { name: "Try again" }).waitFor();
  assert.equal(await rows.count(), 0, `${engine}: the rows have their labels`);
  await page.getByRole("button", { name: "Try again" }).press("Enter");
  await page.locator("main [aria-busy=false]").waitFor();
  const others = page.getByRole("region", { name: "Labelled in another window" });
  assert((await others.innerText()).includes(subject), `${engine}: it is named`);
  for (const [width, height] of [[320, 640], [1280, 800]]) {
    await page.setViewportSize({ width, height });
    await look(engine, page, `conflict-${width}`);
  }
  await others.getByRole("button", { name: `Change to wanted: ${subject}` }).press("Enter");
  await said(page, "1 message labelled.");
  await others.waitFor({ state: "detached" });
  await page.locator("main [aria-busy=false]").waitFor();
  await page.keyboard.press("Control+z");
  await said(page, "Taken back.");
  await page.locator("main [aria-busy=false]").waitFor();
  await page.keyboard.press("Control+z");
  await said(page, `${count - 1} labels taken back.`);
  await page.locator("main [aria-busy=false]").waitFor();
  await takeBack(page, [{ message, label: "spam" }]);
}

/** What a page shows of the sample is in no address, no title and no history. */
async function checkWhatIsLeft(engine, page) {
  assert.match(page.url(), /\/shadow#\/\w+$/, engine);
  assert.match(await page.title(), /^[\w ]+ - Shadow sample - Tabellarius$/, engine);
}

/** Takes a picture of each view, where nothing but a table scrolls sideways. */
async function takePictures(engine, page, views, refused) {
  for (const colorScheme of THEMES) {
    for (const [width, height] of [[1280, 800], [320, 640]]) {
      await page.emulateMedia({ colorScheme });
      await page.setViewportSize({ width, height });
      for (const view of views) {
        await goTo(page, view);
        await page.locator("main [aria-busy=false]").waitFor();
        await page.locator("main :is(iframe, li, .card)").first().waitFor();
        if (view === "queue") {
          await page.frameLocator("iframe").getByText(/^Message number/).waitFor();
        }
        const wide = await page.evaluate(() => {
          const isWide = ({ scrollWidth, clientWidth }) => scrollWidth > clientWidth + 1;
          const scrolls = (element) =>
            /auto|scroll/.test(getComputedStyle(element).overflowX) && isWide(element);
          const found = [...document.querySelectorAll("*")].filter(scrolls);
          const others = found.filter((element) => !element.querySelector(":scope > table"));
          if (isWide(document.documentElement)) others.push(document.documentElement);
          return others.map(({ tagName, className }) => `${tagName}.${className}`);
        });
        assert.deepEqual(wide, [], `${engine}: ${view} at ${width} scrolls sideways`);
        await checkAccess(engine, page, `${view} at ${width}, ${colorScheme}`);
        const path = `${PICTURES}/${engine}-${view}-${colorScheme}-${width}.png`;
        const { length } = refused;
        await page.screenshot({ path });
        // In WebKit, Playwright adds a style for the picture, which the policy refuses.
        refused.length = length;
      }
    }
  }
}

/** Opens a link, and gives the page if this browser keeps its session. */
async function open(browser, link) {
  const context = await browser.newContext(SETTINGS);
  const page = await context.newPage();
  page.on("pageerror", (error) => assert.fail(error));
  const refused = [];
  page.on("console", (line) => line.type() === "error" && refused.push(line.text()));
  await page.goto(link);
  const isOpen = await Promise.race([
    page.locator("h2:focus").waitFor().then(() => true),
    page.getByRole("heading", { name: "This browser did not keep the session" })
      .waitFor()
      .then(() => false),
  ]);
  return { context, page, isOpen, refused };
}

function checkTheWorld(engine, names = []) {
  // The script itself asks for the names of the site.
  const isOurs = ({ kind, what }) =>
    kind === "connection" ? what === `${SITE}:8080` : kind === "name" && names.includes(what);
  const seen = asked().filter((one) => !isOurs(one));
  assert.deepEqual(seen, [], `${engine}: something was asked elsewhere`);
}

/** One browser, from the link to the end. */
async function use(type, way, needsCookie) {
  const engine = type.name();
  const started = Date.now();
  const browser = await type.launch();
  const link = linkIn(await site("link"));
  const { context, page, isOpen, refused } = await open(browser, link);
  if (isOpen) {
    await label(engine, page);
    await loseLabels(engine, page);
    await showTheWarning(engine, page);
    await showLongHeaders(engine, page);
    checkTheWorld(engine);
    await loseTheContentHost(engine, page);
    // The page that Firefox has for a host out of reach looks up its help.
    checkTheWorld(engine, ["support.mozilla.org"]);
    await openFromOutside(engine, context, page.url());
    refused.length = 0;
    await checkWhatIsLeft(engine, page);
    await checkThatTheListWaits(page);
    if (needsCookie) {
      // Some labels, for the pages to have something to show.
      await goTo(page, "queue");
      await message(page);
      for (let at = 1; at <= LABELS; at += 1) {
        const before = await page.locator("iframe").getAttribute("src");
        await page.keyboard.press("w");
        await page.locator(`iframe:not([src="${before}"])`).waitFor();
        await message(page);
      }
      await takePictures(engine, page, ["queue"], refused);
      await goTo(page, "queue");
      await message(page);
      for (let at = LABELS - 1; at >= 0; at -= 1) {
        await page.keyboard.press("z");
        await page.getByText(`${at} of 300 labelled,`).waitFor();
        await page.locator("[aria-busy=false] h2:focus").waitFor();
      }
    }
    const labeled = await labelTheQueue(page);
    await labelFromTheList(engine, page);
    await loseTheList(engine, page);
    refused.length = 0;
    await checkWhatIsLeft(engine, page);
    await compareReports(engine, page);
    if (needsCookie) {
      await takePictures(engine, page, ["list", "differences", "report"], refused);
    }
    await takeBack(page, labeled);
    assert.deepEqual(refused, [], `${engine}: the console has errors`);
    // The link is used up, and says so to whoever opens it again.
    const again = await context.newPage();
    await again.goto(link);
    await again.getByRole("heading", { name: "This link does not work" }).waitFor();
  } else {
    assert(!needsCookie, `${engine} keeps the session`);
  }
  await browser.close();
  checkTheWorld(engine);
  const seconds = Math.round((Date.now() - started) / 1000);
  const what = isOpen ? "labelled and undone" : "said that it keeps no session here";
  console.log(`${engine} ${browser.version()} ${way}: ${what}, ${seconds} s`);
}

/** The proxy of a host that has a certificate, in front of the way in. */
function startTheProxy() {
  const key = { key: readFileSync("/tmp/anywhere.key"), cert: readFileSync("/tmp/anywhere.pem") };
  const proxy = https.createServer(key, (request, response) => {
    const { method, url: path, headers } = request;
    const to = { host: "127.0.0.1", port: 8725, method, path, headers };
    const passed = http.request(to, (answer) => {
      response.writeHead(answer.statusCode, answer.headers);
      answer.pipe(response);
    });
    passed.on("error", () => response.destroy());
    request.pipe(passed);
  });
  proxy.on("tlsClientError", () => {});
  return new Promise((done) => proxy.listen(PROXY_PORT, "127.0.0.1", done));
}

process.on("uncaughtException", (error) => {
  console.error(error);
  process.exit(1);
});

mkdirSync(PICTURES, { recursive: true });
const tunnel = await openTheTunnel(await site("link"));
asked();
await use(chromium, "over ssh", true);
await use(firefox, "over ssh", true);
await use(webkit, "over ssh", false);
await site("behind-a-proxy");
await startTheProxy();
asked();
await use(webkit, "behind a proxy", true);
tunnel.kill();
await site("done");
assert.deepEqual(barriers, [], "axe finds something");
console.log("ok: the sample was labelled in three browsers");
process.exit(0);
