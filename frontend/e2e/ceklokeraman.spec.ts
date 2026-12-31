import { expect, test } from "@playwright/test";

test.describe("CekLokerAman E2E Flows", () => {
  test("analyzes scam BUMN sample and displays BAHAYA verdict with DNS & red flags", async ({
    page,
  }) => {
    await page.route("**/api/v1/analyze", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          risk_score: 95,
          risk_label: "BAHAYA",
          dns_checks: {
            domain: "gmail.com",
            has_mx: true,
            has_spf: true,
            has_dmarc: true,
            is_free_email: true,
          },
          red_flags: [
            {
              code: "FEE_REQUEST",
              severity: "HIGH",
              score: 35,
              title: "Permintaan Biaya / Transfer",
              explanation: "Perusahaan resmi tidak memungut biaya seleksi.",
            },
          ],
          community_flags: 0,
          guidance: ["Hentikan komunikasi dan jangan transfer biaya apa pun."],
          complaint_links: ["OJK Kontak 157: https://kontak157.ojk.go.id"],
          disclaimer: "Indikator risiko awal.",
        }),
      });
    });

    await page.goto("/");
    await page.getByRole("button", { name: /Contoh Loker Palsu BUMN/i }).click();
    await page.getByRole("button", { name: /Verifikasi Lowongan Sekarang/i }).click();

    await expect(page.getByTestId("analyze-result")).toBeVisible();
    await expect(page.getByTestId("risk-label")).toHaveText("BAHAYA");
    await expect(page.getByTestId("risk-score")).toContainText("95/100");
    await expect(page.getByText("Permintaan Biaya / Transfer")).toBeVisible();
  });

  test("privacy policy page renders cleanly", async ({ page }) => {
    await page.goto("/kebijakan-privasi/");
    await expect(
      page.getByRole("heading", { name: /Kebijakan Privasi CekLokerAman/i }),
    ).toBeVisible();
  });
});
