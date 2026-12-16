// Headless browser QA for a deployed file manager instance.
// Usage:
//   FM_TOKEN=<token> node /path/to/browser.mjs \
//     "http://<host>:8983/solr/<collection>/fm?file=fm.html&contentType=text%2Fhtml" \
//     --script qa_fm.mjs --timeout 30000
export default async function run(page, ui) {
  const token = process.env.FM_TOKEN;
  if (!token) return { error: "FM_TOKEN not set" };

  const result = {};

  await page.waitForSelector("#tokenInput", { timeout: 15000 });
  result.loginVisible = await page.isVisible("#login");
  await page.fill("#tokenInput", token);
  await page.click("#loginBtn");

  await page.waitForSelector("#app:not(.hidden)", { timeout: 20000 });
  await page.waitForFunction(() => document.querySelectorAll("#files tr").length > 0, { timeout: 20000 });
  result.hostInfo = (await page.textContent("#hostInfo")) || "";
  result.initialPath = await page.inputValue("#pathInput");
  result.initialRows = await page.$$eval("#files tr", rows =>
    rows.slice(0, 8).map(r => r.innerText.replace(/\s+/g, " ").trim())
  );

  await page.fill("#pathInput", "/etc");
  await page.press("#pathInput", "Enter");
  await page.waitForFunction(() => document.querySelector("#pathInput").value === "/etc", { timeout: 15000 });
  await page.waitForFunction(
    () => Array.from(document.querySelectorAll(".name-link")).some(a => a.textContent === "hostname"),
    { timeout: 15000 }
  );
  result.etcRowsSample = await page.$$eval(".name-link", as =>
    as.slice(0, 12).map(a => a.textContent)
  );

  await page.locator("a.name-link", { hasText: /^hostname$/ }).first().click();
  await page.waitForSelector("#modal:not(.hidden)", { timeout: 15000 });
  result.modalTitle = (await page.textContent("#modalTitle")) || "";
  result.modalSub = (await page.textContent("#modalSub")) || "";
  result.editorText = await page.inputValue("#editor");
  await page.screenshot({ path: "/tmp/fm_qa_editor.png" });
  await page.click("#modalCloseBtn");
  await page.waitForSelector("#modal", { state: "hidden", timeout: 10000 });

  await page.fill("#pathInput", "/var/solr/data");
  await page.press("#pathInput", "Enter");
  await page.waitForFunction(() => document.querySelector("#pathInput").value === "/var/solr/data", { timeout: 15000 });
  await page.waitForTimeout(800);
  result.dataPath = await page.inputValue("#pathInput");
  result.dataRowCount = await page.$$eval("#files tr", rows => rows.length);
  await page.screenshot({ path: "/tmp/fm_qa_data.png" });

  return result;
}
