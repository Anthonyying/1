import { expect, test, type Page } from "@playwright/test";

const username = process.env.E2E_USERNAME ?? "admin";
const password = process.env.E2E_PASSWORD ?? "";

test.beforeAll(() => {
  if (!password) throw new Error("Set E2E_PASSWORD to the password of the seeded administrator.");
});

async function login(page: Page) {
  await page.goto("/");
  await page.getByLabel("使用者名稱").fill(username);
  await page.getByLabel("密碼").fill(password);
  await page.getByRole("button", { name: "登入" }).click();
  await expect(page.getByRole("heading", { name: "監控總覽" })).toBeVisible();
}

async function openFirstAlert(page: Page) {
  await page.getByRole("link", { name: "警報管理" }).click();
  await page.getByTestId("alert-row").first().click();
  const detail = page.getByRole("complementary", { name: "警報詳情" });
  await expect(detail.getByLabel("處理狀態")).toBeVisible();
  return detail;
}

test("rejects a wrong password", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("使用者名稱").fill(username);
  await page.getByLabel("密碼").fill("definitely-wrong");
  await page.getByRole("button", { name: "登入" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("heading", { name: "登入監控平台" })).toBeVisible();
});

test("keeps the session on reload and ends it on logout", async ({ page }) => {
  await login(page);
  await page.reload();
  await expect(page.getByRole("heading", { name: "監控總覽" })).toBeVisible();
  await page.getByRole("button", { name: "登出" }).click();
  await expect(page.getByRole("heading", { name: "登入監控平台" })).toBeVisible();
  await page.goto("/alerts");
  await expect(page.getByRole("heading", { name: "登入監控平台" })).toBeVisible();
});

test("dashboard shows the numbers the API returned", async ({ page }) => {
  const response = page.waitForResponse((r) => r.url().includes("/dashboard/summary?hours=720"));
  await login(page);
  await page.getByRole("button", { name: "30 天" }).click();
  const summary = await (await response).json();
  expect(summary.alerts_total).toBeGreaterThan(0);
  for (const level of ["critical", "high", "medium", "low"]) {
    await expect(page.getByTestId(`count-${level}`)).toHaveText(summary.by_severity[level].toLocaleString("zh-TW"));
  }
  for (const title of ["安全事件時間軸", "流量趨勢", "登入趨勢"]) {
    await expect(page.getByRole("region", { name: title }).locator("svg path").first()).toBeAttached();
  }
  await expect(page.getByText("即時更新中", { exact: true })).toBeAttached();
});

test("filters and searches alerts", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "警報管理" }).click();
  await expect(page.getByTestId("alert-row").first()).toBeVisible();
  const rows = page.getByTestId("alert-row");
  const title = await rows.first().getByRole("button").innerText();

  await page.getByRole("button", { name: "高", exact: true }).click();
  await expect(page).toHaveURL(/severity=high/);
  await expect(rows.filter({ hasNotText: "高" })).toHaveCount(0);
  await page.getByRole("button", { name: "清除篩選" }).click();

  await page.getByLabel("搜尋警報").fill(title);
  await expect(page).toHaveURL(/q=/);
  await expect(rows.first()).toContainText(title);
  await page.getByLabel("搜尋警報").fill("no-such-alert-zzz");
  await expect(page.getByText("沒有符合條件的警報")).toBeVisible();
});

test("saves status, note and false positive mark", async ({ page }) => {
  await login(page);
  let detail = await openFirstAlert(page);
  const status = detail.getByLabel("處理狀態");
  const next = (await status.inputValue()) === "investigating" ? "open" : "investigating";
  await status.selectOption(next);
  await expect(status).toBeEnabled();
  await expect(status).toHaveValue(next);

  const note = `e2e ${Date.now()}`;
  await detail.getByLabel("新增處理紀錄").fill(note);
  await detail.getByRole("button", { name: "新增紀錄" }).click();
  await expect(detail.getByText(note)).toBeVisible();

  await detail.getByRole("button", { name: "標記為誤報" }).click();
  await expect(detail.getByRole("button", { name: "取消誤報標記" })).toBeVisible();

  await page.reload();
  detail = page.getByRole("complementary", { name: "警報詳情" });
  await expect(detail.getByLabel("處理狀態")).toHaveValue(next);
  await expect(detail.getByText(note)).toBeVisible();
  await detail.getByRole("button", { name: "取消誤報標記" }).click();
  await expect(detail.getByRole("button", { name: "標記為誤報" })).toBeVisible();
});

test("another session sees a change without reloading", async ({ page, browser }) => {
  await login(page);
  const detail = await openFirstAlert(page);
  const context = await browser.newContext();
  const other = await context.newPage();
  await login(other);
  await other.goto(new URL(page.url()).pathname);
  const status = other.getByLabel("處理狀態");
  await expect(status).toBeVisible();
  await expect(other.getByText("即時更新中", { exact: true })).toBeAttached();
  const next = (await status.inputValue()) === "resolved" ? "open" : "resolved";
  await detail.getByLabel("處理狀態").selectOption(next);
  await expect(status).toHaveValue(next);
  await context.close();
});

test("assistant answers from stored alerts and explains one", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "AI 助手" }).click();
  await expect(page.getByTestId("ai-mode")).toContainText("模擬模式");
  await page.getByLabel("輸入問題").fill("過去 30 天有哪些警報？");
  await page.getByRole("button", { name: "送出問題" }).click();
  await expect(page.getByTestId("ai-answer")).toContainText(/共有 \d+ 個警報/);
  await page.getByTestId("ai-answer").getByRole("link").first().click();

  const detail = page.getByRole("complementary", { name: "警報詳情" });
  await detail.getByRole("button", { name: "處理建議" }).click();
  await expect(detail.getByTestId("ai-answer")).toContainText("現在該做的事");
});
