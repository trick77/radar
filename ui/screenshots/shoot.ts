// Takes the README's screenshots: the real UI from Vite's dev server, its API
// answered from demo.ts. No hub runs. Run it with `make screenshots`.
import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { chromium, type Browser, type Page } from "playwright";
import { createServer } from "vite";

import { me, overview, topVuln, vuln } from "./demo.ts";

const uiDir = fileURLToPath(new URL("..", import.meta.url));
const outDir = new URL("../../docs/img/", import.meta.url);

const viewport = { width: 1440, height: 900 };
// A page up to this high is taken whole, a longer one only its first screen.
const wholeMax = 2 * viewport.height;

const answers: Record<string, unknown> = {
  "/api/v1/me": me,
  "/api/v1/overview": overview,
  [`/api/v1/vulns/${topVuln}`]: vuln,
};

const shots = [
  { file: "overview.png", path: "/", shows: "WordPress" },
  { file: "vuln.png", path: `/v/${topVuln}`, shows: "Why it is urgent" },
];

// stubApi answers the page's API calls. The promise it returns only ever
// rejects: on a call demo.ts has no answer for, or an error in the page.
async function stubApi(page: Page): Promise<{ failed: Promise<never> }> {
  let fail: (err: Error) => void = () => {};
  const failed = new Promise<never>((_, reject) => {
    fail = reject;
  });
  // It may reject while nobody waits for it yet.
  failed.catch(() => {});
  page.on("pageerror", fail);
  await page.route(
    (url) => url.pathname.startsWith("/api/"),
    async (route) => {
      const { pathname } = new URL(route.request().url());
      // Never answered: the change stream stays open and silent.
      if (pathname === "/api/v1/events") return;
      if (pathname in answers) {
        await route.fulfill({ json: answers[pathname] });
        return;
      }
      fail(new Error(`no demo answer for ${pathname}`));
      await route.abort();
    },
  );
  return { failed };
}

async function shoot(
  browser: Browser,
  base: string,
  { path, shows }: (typeof shots)[number],
): Promise<Buffer> {
  const context = await browser.newContext({
    viewport,
    deviceScaleFactor: 2,
    timezoneId: "Europe/Zurich",
    locale: "en-GB",
  });
  const page = await context.newPage();
  const { failed } = await stubApi(page);
  const take = async () => {
    await page.goto(new URL(path, base).href);
    await page.getByText(shows).first().waitFor();
    const height = await page.evaluate(async () => {
      await document.fonts.ready;
      return document.documentElement.scrollHeight;
    });
    return page.screenshot({
      fullPage: height <= wholeMax,
      animations: "disabled",
    });
  };
  const png = await Promise.race([take(), failed]);
  await context.close();
  return png;
}

const server = await createServer({
  root: uiDir,
  logLevel: "warn",
  server: { host: "127.0.0.1", port: 0 },
});
let browser: Browser | undefined;
try {
  await server.listen();
  const base = server.resolvedUrls?.local[0];
  if (!base) throw new Error("the dev server has no address");
  browser = await chromium.launch();
  // Written only once all are taken: a failed run leaves the old ones alone.
  const pngs: Buffer[] = [];
  for (const shot of shots) pngs.push(await shoot(browser, base, shot));
  await mkdir(outDir, { recursive: true });
  for (const [i, { file }] of shots.entries()) {
    await writeFile(new URL(file, outDir), pngs[i]);
    console.log(`docs/img/${file}`);
  }
} finally {
  await browser?.close();
  await server.close();
}
