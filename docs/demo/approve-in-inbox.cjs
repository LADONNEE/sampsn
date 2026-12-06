// The credit manager approves the pending request in the real approvals inbox, in a real browser.
// Usage: node approve-in-inbox.cjs APPROVALS_URL APPROVER_TOKEN APPROVAL_ID OUT_DIR
// Saves OUT_DIR/inbox-before.png (request waiting, token entered), OUT_DIR/inbox-after.png and
// OUT_DIR/inbox-approve-box.json (where the Approve button is).
const { chromium } = require("playwright");
const path = require("node:path");
const fs = require("node:fs");

(async () => {
  const [url, token, id, out] = process.argv.slice(2);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 900, height: 280 }, deviceScaleFactor: 2 });
  await page.goto(url);
  await page.waitForSelector(`#${id}`);
  await page.fill("#tok", token);
  await page.screenshot({ path: path.join(out, "inbox-before.png") });
  // Where the Approve button is, as fractions of the screenshot, so the video can point at it.
  const b = await page.locator(`#${id} button.ok`).boundingBox();
  const v = page.viewportSize();
  fs.writeFileSync(path.join(out, "inbox-approve-box.json"),
    JSON.stringify({ left: b.x / v.width, top: b.y / v.height, width: b.width / v.width, height: b.height / v.height }));
  await page.click(`#${id} button.ok`);
  await page.waitForSelector(`#${id}`, { state: "detached" });
  await page.screenshot({ path: path.join(out, "inbox-after.png") });
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
