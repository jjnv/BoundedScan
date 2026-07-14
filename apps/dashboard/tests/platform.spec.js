import { expect, test } from "@playwright/test";

test("runs the isolated workflow and manages encrypted credentials", async ({
  page,
}) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Centro de control" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Preparar demo" }).click();

  await expect(page.getByRole("heading", { name: "Campañas" })).toBeVisible();
  await page.getByRole("button", { name: /Campaña guiada BoundedScan/ }).click();
  await page.getByRole("button", { name: "Ejecutar" }).click();
  await expect(
    page.getByText("Campaña encolada", { exact: false }),
  ).toBeVisible();
  await expect(page.locator(".status.completed").first()).toBeVisible({
    timeout: 30_000,
  });
  await page.getByRole("link", { name: "Hallazgos" }).click();
  await expect(page.getByRole("heading", { name: "Hallazgos" })).toBeVisible();
  await expect(page.locator(".findings-table .table-row.clickable").first()).toBeVisible();

  await page.getByRole("link", { name: "Informes" }).click();
  await expect(page.locator(".report-list article").first()).toBeVisible();
  await page.getByLabel("Formato").selectOption("pdf");
  await page.getByRole("button", { name: "Generar informe" }).click();
  await expect(page.getByText("Informe generado y listo para descargar.")).toBeVisible();
  await expect(page.locator(".report-list article").filter({ hasText: "PDF" })).toBeVisible();

  await page.getByRole("link", { name: "Pentest" }).click();
  await page.getByLabel("Valor secreto").fill("Bearer playwright-test-only");
  await page.getByRole("button", { name: "Guardar credencial" }).click();
  await expect(page.getByLabel("Credenciales guardadas")).toContainText(
    "Sesión de pruebas",
  );
  await page.getByRole("button", { name: "Revocar Sesión de pruebas" }).click();
  await expect(page.getByLabel("Credenciales guardadas")).toHaveCount(0);
});

test("captures deterministic portfolio screenshots", async ({ page }) => {
  test.skip(
    process.env.BOUNDEDSCAN_CAPTURE_SCREENSHOTS !== "1",
    "portfolio capture is opt-in",
  );
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto("/");
  await page.getByRole("button", { name: "Preparar demo" }).click();
  await page.getByRole("button", { name: /Campaña guiada BoundedScan/ }).click();
  await page.getByRole("button", { name: "Ejecutar" }).click();
  await expect(page.locator(".status.completed").first()).toBeVisible({
    timeout: 30_000,
  });
  await page.waitForTimeout(5_000);

  await page.getByRole("link", { name: "Resumen" }).click();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../../docs/assets/dashboard-overview.png",
    fullPage: false,
  });
  await page.getByRole("link", { name: "Campañas" }).click();
  await page.getByRole("button", { name: /Campaña guiada BoundedScan/ }).click();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../../docs/assets/campaign-timeline.png",
    fullPage: false,
  });
  await page.getByRole("link", { name: "Hallazgos" }).click();
  await page.locator(".findings-table .table-row.clickable").first().click();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../../docs/assets/finding-investigation.png",
    fullPage: false,
  });

  await page.getByRole("link", { name: "Informes" }).click();
  await page
    .getByLabel("Campaña")
    .selectOption({ label: "Campaña guiada BoundedScan" });
  await page.getByLabel("Formato").selectOption("pdf");
  await page.getByRole("button", { name: "Generar informe" }).click();
  await expect(page.getByText("Informe generado y listo para descargar.")).toBeVisible();
  await expect(page.locator(".report-list article").filter({ hasText: "PDF" })).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../../docs/assets/report-library.png",
    fullPage: false,
  });

  await page.getByRole("link", { name: "Pentest" }).click();
  await expect(page.getByRole("heading", { name: "Pentest controlado" })).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../../docs/assets/authorized-validation.png",
    fullPage: false,
  });
});
