import { test, expect } from "@playwright/test";

test("create, confirm, download, and recover in an independent browser context", async ({ page, browser }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Create an identity", exact: true }).click();
  const phraseList = page.getByRole("list", { name: "Recovery phrase" });
  await expect(phraseList).toBeVisible();
  const words = await phraseList.getByRole("listitem").allTextContents();
  await expect(page.getByRole("button", { name: "Check my phrase" })).toBeDisabled();
  await page.getByLabel("I have written down all 12 words in order.").check();
  await page.getByRole("button", { name: "Check my phrase" }).click();
  const labels = await page.locator(".word-inputs label").allTextContents();
  for (const label of labels) {
    await page.getByLabel(label.trim(), { exact: true }).fill("incorrect");
  }
  await page.getByRole("button", { name: "Confirm words" }).click();
  await expect(page.getByRole("alert")).toContainText("do not match");
  for (const label of labels) {
    const number = Number(label.match(/\d+/)![0]);
    await page.getByLabel(label.trim(), { exact: true }).fill(words[number - 1]);
  }
  await page.getByRole("button", { name: "Confirm words" }).click();
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download encrypted backup" }).click();
  const download = await downloading;
  const path = await download.path();
  if (!path) throw new Error("Backup download did not complete");
  await page.getByRole("button", { name: "I have saved the file" }).click();
  const fingerprint = await page.locator(".identity-details code").first().textContent();
  await page.getByRole("button", { name: "Close identity" }).click();

  const context = await browser.newContext();
  try {
    const recovering = await context.newPage();
    await recovering.goto("http://127.0.0.1:4174");
    await recovering.getByRole("button", { name: "Restore an identity" }).click();
    await recovering.getByLabel("Encrypted backup", { exact: true }).setInputFiles(path);
    await recovering.getByLabel("Your 12 recovery words").fill(words.join(" "));
    await recovering.getByRole("button", { name: "Restore identity", exact: true }).click();
    await expect(recovering.getByRole("heading", { name: "Your keys are ready." })).toBeVisible();
    await expect(recovering.locator(".identity-details code").first()).toHaveText(fingerprint!);
    await expect(recovering.locator("textarea")).toHaveCount(0);
    expect(await recovering.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);
  } finally {
    await context.close();
  }
});
