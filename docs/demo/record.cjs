// Records player.html replaying a capture into a 1280x720 video.
// Usage: node record.cjs CAPTURE_DIR OUT.webm
const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");

(async () => {
  const [cap, outFile] = process.argv.slice(2);
  const transcript = JSON.parse(fs.readFileSync(path.join(cap, "transcript.json"), "utf8"));
  const png = (f) => "data:image/png;base64," + fs.readFileSync(path.join(cap, f)).toString("base64");
  transcript.images = { before: png(transcript.approval.inbox_before), after: png(transcript.approval.inbox_after) };
  const vdir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "sampsn-vid-"));
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 },
    recordVideo: { dir: vdir, size: { width: 1280, height: 720 } } });
  await ctx.addInitScript((t) => { window.TRANSCRIPT = t; }, transcript);
  const page = await ctx.newPage();
  page.on("pageerror", (e) => { console.error("page error:", e); process.exit(1); });
  await page.goto("file://" + path.join(__dirname, "player.html"));
  await page.evaluate(() => document.fonts.ready);
  const t0 = Date.now();
  await page.evaluate(() => window.PLAY());
  await page.waitForTimeout(300);
  console.log(`played ${(Date.now() - t0) / 1000}s`);
  const video = page.video();
  await ctx.close();
  fs.copyFileSync(await video.path(), outFile);
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
