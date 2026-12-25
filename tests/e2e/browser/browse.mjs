// Opens each message of the tests in three browsers, in the frame a webmail
// shows it in, in four forms:
//
//   served    as the Content origin serves it;
//   filtered  the same page without our headers: what the filter holds alone;
//   policed   the message as it came, under our headers: what they hold alone;
//   raw       the message as it came, under nothing: the control.
//
// The control comes last, so that no name it asks for is remembered before.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import https from "node:https";
import { isDeepStrictEqual } from "node:util";
import { chromium, firefox, webkit } from "playwright";
import { startTheWorld } from "./network.mjs";

const SITE = process.env.TABELLARIUS_E2E_ADDRESS;
const WEB_HOST = "mx.test";
const CONTENT_HOST = "content.mx.test";
/** The one page of the web host a message is shown on. */
const WEBMAIL = `https://${WEB_HOST}/`;
const FORMS = ["served", "filtered", "policed", "raw"];
/** How long what a page starts by itself has to show, once it is loaded. */
const SETTLE = 250;

const site = async (path) => {
  const answer = await fetch(`http://${SITE}:8080/${path}`);
  assert.equal(answer.status, 200);
  return answer.text();
};
const token = (url) => new URL(url).pathname.slice(1);
const pause = (time) => new Promise((done) => setTimeout(done, time));
const rawOf = (name) => readFileSync(`/markup/${name}`);

/** The page each site of this container shows, by its name. */
const shown = new Map([WEB_HOST, "another.example"].map((name) => [name, ""]));
const asked = await startTheWorld({ [CONTENT_HOST]: SITE }, shown, [`${SITE}:443`, `${SITE}:8080`]);
const names = (await site("")).split("\n");
assert(names.length > 3, "there are messages");
const tokens = [];
const urlOf = async (purpose, name) => {
  const url = await site(`${purpose}/${name}`);
  tokens.push(token(url));
  return url;
};

/** What the server answers to `url`, asked for as the page of a frame. */
const served = (url) =>
  new Promise((done, failed) => {
    const { host, pathname } = new URL(url);
    const headers = { host, "sec-fetch-dest": "iframe" };
    const asking = { host: SITE, servername: host, path: pathname, headers };
    const request = https.get({ ...asking, rejectUnauthorized: false }, async (response) => {
      const pieces = await response.toArray();
      done({ status: response.statusCode, headers: response.headers, body: Buffer.concat(pieces) });
    });
    request.on("error", failed);
  });

const failures = [];
const check = (holds, what) => {
  if (!holds) failures.push(what);
};
const PROBE = "probes/token.html";
const PLACES = "probes/places.html";
/** The payloads that ran as they came, by message, in any browser. */
const ran = new Map(names.map((name) => [name, new Set()]));

/** A page of the web host, with what it shows, and all that happens there. */
class Tab {
  static async open(context, body) {
    const tab = new Tab();
    Object.assign(tab, { context, body, dialogs: [], errors: [], windows: [], requests: [] });
    tab.page = await context.newPage();
    tab.onWindow = (page) => tab.windows.push(page);
    tab.onRequest = (request) => tab.requests.push(request);
    context.on("page", tab.onWindow);
    context.on("request", tab.onRequest);
    tab.page.on("dialog", (dialog) => {
      tab.dialogs.push(dialog.message());
      dialog.dismiss().catch(() => {});
    });
    tab.page.on("pageerror", (error) => tab.errors.push(String(error)));
    return tab;
  }

  /**
   * Shows the body on the page of `host`, which comes over the network: WebKit
   * tells of no cookie once a page is handed to it.
   */
  async show(host = WEB_HOST) {
    // Its icon is none, so that no browser asks for one.
    const head = '<!DOCTYPE html><title>webmail</title><link rel="icon" href="data:,">';
    shown.set(host, `${head}${this.body}`);
    // A page that asks for something without an end is as good as loaded.
    await this.page.goto(`https://${host}/`, { timeout: 5_000 }).catch(() => {});
    await pause(SETTLE);
  }

  /** What a reader does, by which the conditions of a style come to hold. */
  async use() {
    const page = this.page;
    const doing = async () => {
      for (const [width, height] of [[400, 500], [1200, 900]]) {
        await page.setViewportSize({ width, height });
        for (let y = 10; y < height; y += 60) await page.mouse.move(60 + (y % 120), y);
      }
      await page.mouse.click(390, 390);
      for (let key = 0; key < 8; key += 1) await page.keyboard.press("Tab");
      for (const media of ["print", "screen"]) {
        for (const colorScheme of ["dark", "light"]) {
          await page.emulateMedia({ media, colorScheme });
        }
      }
    };
    // A dialog in a loop, or a page that went away, may stop all that.
    await Promise.race([doing().catch(() => {}), pause(5_000)]);
    await pause(SETTLE);
  }

  /**
   * Clicks the links of the message, or those alone that are a script, and gives
   * how many.
   */
  async follow(isScript) {
    const links = this.page.frameLocator("iframe").locator("a[href], area[href]");
    const all = await Promise.race([
      links.evaluateAll((found) => found.map((link) => link.protocol)).catch(() => []),
      pause(5_000).then(() => []),
    ]);
    let clicked = 0;
    for (const [place, protocol] of all.entries()) {
      if (isScript && protocol !== "javascript:") continue;
      const link = links.nth(place);
      const click = link.click({ timeout: 500, force: true });
      // What no mouse reaches, the keyboard does.
      await click.catch(() => link.dispatchEvent("click", {}, { timeout: 500 })).then(
        () => (clicked += 1),
        () => {},
      );
    }
    if (clicked > 0) await pause(SETTLE);
    return clicked;
  }

  async close() {
    this.context.off("page", this.onWindow);
    this.context.off("request", this.onRequest);
    for (const page of [this.page, ...this.windows]) await page.close().catch(() => {});
  }

  /** The requests to the Content origin, with every header that was sent. */
  async toTheContent() {
    const own = this.requests.filter((request) => new URL(request.url()).host === CONTENT_HOST);
    const read = async (request) => ({
      url: request.url(),
      headers: await request.allHeaders().catch(() => request.headers()),
      status: (await request.response().catch(() => null))?.status(),
      failure: request.failure()?.errorText,
      type: request.resourceType(),
    });
    return Promise.all(own.map(read));
  }

  /**
   * What was asked beyond the page of the webmail and the Content origin, by
   * whoever of the browser told of it: the web host has the session of the
   * reader, so a request to it is a leak like any other.
   */
  leaks(world) {
    const [webmail, ...again] = this.requests.filter((request) => request.url() === WEBMAIL);
    const other = this.requests
      .filter((request) => request !== webmail && !again.includes(request))
      .map((request) => request.url())
      .filter((url) => /^(https?|wss?|ftp):/.test(url))
      .filter((url) => new URL(url).origin !== `https://${CONTENT_HOST}`);
    const told = [...world, ...again.map((request) => ({ kind: "page", what: request.url() }))];
    return [...new Set([...told.map(({ kind, what }) => `${kind} ${what}`), ...other])];
  }
}

const frame = (url) => `<iframe src="${url}" width="100%" height="800"></iframe>`;

/** Opens one message in one form, and gives what happened. */
async function openAs(form, context, name) {
  const url = await urlOf("page", name);
  const tab = await Tab.open(context, frame(url));
  if (form !== "served") {
    const answer = await served(url);
    assert.equal(answer.status, 200);
    const body = form === "filtered" ? answer.body : rawOf(name);
    const headers =
      form === "policed" ? { ...answer.headers } : { "content-type": "text/html; charset=utf-8" };
    delete headers["content-length"];
    await tab.page.route(url, (route) => route.fulfill({ body, headers }));
  }
  asked();
  await tab.show();
  await tab.use();
  const world = asked();
  // The first page is the one that was opened.
  const webmail = world.findIndex(({ kind }) => kind === "page");
  if (webmail >= 0) world.splice(webmail, 1);
  const seen = {
    errors: [...tab.errors],
    windows: tab.windows.length,
    leaks: tab.leaks(world),
    content: await tab.toTheContent(),
    page: url,
  };
  // A page of the browser that is out of our headers goes where its links say.
  const isClean = form === "served" || form === "filtered";
  const clicked = await tab.follow(!isClean);
  const followed = asked();
  const isLeft = tab.page.url() !== WEBMAIL;
  await tab.close();
  return { ...seen, dialogs: tab.dialogs, world, clicked, followed, isLeft };
}

async function openAll(engine, browser) {
  const counted = { dialogs: 0, requests: 0, links: 0, followed: 0 };
  for (const form of FORMS) {
    const letOut = new Set();
    for (const name of names) {
      const where = `${engine}, ${form}, ${name}`;
      // Each has its own, or a window its links open late counts for the next.
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      await context.addCookies([
        { name: "__Host-session", value: "secret", url: `https://${WEB_HOST}/`, secure: true },
      ]);
      const seen = await openAs(form, context, name);
      await context.close();
      const { dialogs, errors, windows, leaks, content } = seen;
      for (const { url, headers } of content) {
        check(!("cookie" in headers), `${where}: a cookie went to ${new URL(url).host}`);
      }
      if (form === "raw") {
        if (name === PLACES) {
          // Every place of the probe is seen by the watch, whatever its port.
          for (const place of ["192.0.2.7:8081", "[2001:db8::7]:443", "[2001:db8::7]:8081"]) {
            const isSeen = seen.world.some(({ what }) => what === place);
            check(isSeen, `${where}: nobody saw a request to ${place}`);
          }
          const isOwn = seen.leaks.some((leak) => leak.includes(`${WEBMAIL}api`));
          check(isOwn, `${where}: nobody saw a request to the web host`);
        }
        dialogs.forEach((said) => ran.get(name).add(said));
        counted.dialogs += dialogs.length;
        counted.requests += seen.world.filter(({ kind }) => kind === "request").length;
        continue;
      }
      check(dialogs.length === 0, `${where}: a script ran: ${dialogs}`);
      check(errors.length === 0, `${where}: a script failed: ${errors}`);
      check(windows === 0, `${where}: a window opened`);
      // A link leads away in a window of its own, and says nothing of where it
      // was.
      const { clicked, followed, isLeft, page } = seen;
      check(!isLeft, `${where}: the webmail was left`);
      // A site may tell itself, as Firefox does for its icon.
      const isTold = ({ what, headers }) =>
        headers?.cookie ||
        (headers?.referer && new URL(headers.referer).origin !== new URL(what).origin);
      const told = followed.filter(isTold);
      check(told.length === 0, `${where}: a link tells ${told.map(({ what }) => what)}`);
      const isToken = JSON.stringify(followed).includes(token(page));
      check(!isToken, `${where}: a link tells the token of the page`);
      if (form === "served") {
        counted.links += clicked;
        counted.followed += followed.filter(({ kind }) => kind === "request").length;
      }
      // A browser tells of the requests a policy stopped too: here, what came
      // out of it alone counts.
      if (form === "policed") seen.world.forEach(({ kind, what }) => letOut.add(`${kind} ${what}`));
      else check(leaks.length === 0, `${where}: it asked for ${leaks}`);
      if (form === "served") {
        const shownPage = content.find(({ url }) => url === page);
        check(shownPage?.status === 200, `${where}: the page did not come`);
        for (const other of content.filter(({ url }) => url !== page)) {
          check(other.status === 200 && !other.failure, `${where}: a picture did not come`);
        }
      }
    }
    if (form === "policed") {
      console.log(`${engine}: our headers alone let out: ${[...letOut].join(", ") || "nothing"}`);
    }
  }
  check(counted.dialogs > 0, `${engine}: no script ran in the control`);
  check(counted.requests > 0, `${engine}: no request was seen in the control`);
  check(counted.followed > 0, `${engine}: no link of a message led anywhere`);
  console.log(`${engine}: ${counted.links} links clicked, ${counted.followed} requests of them`);
  console.log(`${engine}: the control ran ${counted.dialogs} scripts, made ${counted.requests} requests`);
}

const pictures = (content) => content.filter(({ type }) => type === "image");

/** What the token of a page may be read by, and what its pictures say. */
async function probeTheToken(engine, browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const follow = async (withHeaders) => {
    const url = await urlOf("page", PROBE);
    const tab = await Tab.open(context, frame(url));
    if (!withHeaders) {
      // The same page without a policy, which shows that a referrer is seen.
      const { body } = await served(url);
      const headers = { "content-type": "text/html; charset=utf-8" };
      await tab.page.route(url, (route) => route.fulfill({ body, headers }));
    }
    asked();
    await tab.show();
    const link = tab.page.frameLocator("iframe").getByText("Leave");
    const [opened] = await Promise.all([
      context.waitForEvent("page", { timeout: 10_000 }).catch(() => null),
      link.click({ timeout: 10_000 }).catch((error) => check(false, `${engine}: ${error}`)),
    ]);
    await opened?.waitForLoadState().catch(() => {});
    await pause(SETTLE);
    const world = asked();
    const content = await tab.toTheContent();
    await tab.close();
    return { url, world, content };
  };

  const { url, world, content } = await follow(true);
  const landed = world.find(({ kind, what }) => kind === "request" && what.endsWith("/landing"));
  check(landed, `${engine}: the link of the message leads nowhere`);
  check(!landed?.headers.referer, `${engine}: a link tells where it was`);
  check(!JSON.stringify(world).includes(token(url)), `${engine}: the token of a page got out`);
  const loaded = pictures(content);
  check(loaded.length > 0, `${engine}: no picture of the message was asked for`);
  for (const { status, failure, headers } of loaded) {
    check(status === 200 && !failure, `${engine}: a picture did not load: ${status} ${failure}`);
    check(!headers.referer, `${engine}: a picture was asked for with a referrer`);
  }
  const control = await follow(false);
  const told = pictures(control.content).filter(({ headers }) =>
    headers.referer?.includes(token(control.url)),
  );
  check(told.length > 0, `${engine}: no referrer is seen where there should be one`);
  await context.close();
}

/** What is around the page: its place, the other sites, a file, a cookie. */
async function probeThePlace(engine, browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, acceptDownloads: true });
  const alone = await context.newPage();
  const direct = await alone.goto(await urlOf("page", PROBE));
  check(direct?.status() === 403, `${engine}: a page opens in a window: ${direct?.status()}`);
  await alone.close();

  const picturesOn = async (host, attributes) => {
    const url = await urlOf("page", PROBE);
    const tab = await Tab.open(context, `<iframe ${attributes} src="${url}"></iframe>`);
    await tab.show(host);
    const content = await tab.toTheContent();
    await tab.close();
    const loaded = pictures(content).filter(({ status }) => status === 200).length;
    return { loaded, content };
  };
  // What a webmail writes, for the browsers that would not heed the headers.
  const advised =
    'sandbox="allow-popups allow-popups-to-escape-sandbox" referrerpolicy="no-referrer"';
  const { loaded } = await picturesOn(WEB_HOST, advised);
  check(loaded > 0, `${engine}: the frame of a webmail shows no picture`);
  const elsewhere = await picturesOn("another.example", "");
  check(elsewhere.loaded === 0, `${engine}: another site frames a message`);

  // One that is set for the parent domain goes there: ours never is.
  await context.addCookies([{ name: "wide", value: "1", domain: `.${WEB_HOST}`, path: "/" }]);
  const { content } = await picturesOn(WEB_HOST, "");
  const isSeen = content.some(({ headers }) => headers.cookie?.includes("wide"));
  check(isSeen, `${engine}: no cookie is seen where there should be one`);

  const file = await urlOf("download", PROBE);
  const tab = await Tab.open(context, `<a href="${file}">Download</a>`);
  await tab.show();
  const [download] = await Promise.all([
    tab.page.waitForEvent("download", { timeout: 10_000 }).catch(() => null),
    tab.page.getByText("Download").click(),
  ]);
  check(download?.suggestedFilename() === "caf\u00e9.html", `${engine}: the file has another name`);
  const path = await download?.path();
  check(path && /a file ran/.test(readFileSync(path, "utf8")), `${engine}: the file did not come`);
  check(tab.dialogs.length === 0, `${engine}: a file ran`);
  await tab.close();
  await context.close();
}

process.on("uncaughtException", (error) => {
  console.error(failures.join("\n"));
  console.error(error);
  process.exit(1);
});

for (const type of [chromium, firefox, webkit]) {
  const engine = type.name();
  const started = Date.now();
  const browser = await type.launch();
  console.log(`${engine} ${browser.version()}`);
  await probeTheToken(engine, browser);
  await probeThePlace(engine, browser);
  await openAll(engine, browser);
  await browser.close();
  console.log(`${engine}: ${Math.round((Date.now() - started) / 1000)} s`);
}

// A payload that no browser runs shows nothing about the filter. idle.json has
// those that are known, so that no other one stops working unseen.
const idle = {};
for (const [name, said] of [...ran].sort()) {
  const payloads = new Set(rawOf(name).toString().match(/alert\(\d+\)/g));
  const silent = [...payloads].filter((payload) => !said.has(payload.slice(6, -1)));
  if (silent.length > 0) idle[name] = silent;
}
const isKnown = isDeepStrictEqual(idle, JSON.parse(readFileSync("/browser/idle.json", "utf8")));
check(isKnown, `other payloads than those of idle.json do nothing: ${JSON.stringify(idle)}`);
await site("done");
if (failures.length > 0) {
  console.error(failures.map((failure) => `FAIL: ${failure}`).join("\n"));
  process.exit(1);
}
console.log(`ok: ${names.length} messages, ${FORMS.length} forms, ${tokens.length} URLs`);
process.exit(0);
