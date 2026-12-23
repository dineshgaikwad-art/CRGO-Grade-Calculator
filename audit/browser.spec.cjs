const { test, expect } = require('@playwright/test');

const BASE_URL =
    process.env.AUDIT_BASE_URL || 'http://127.0.0.1:8091';

test('Application loads successfully', async ({ page }) => {
    const response = await page.goto(BASE_URL);

    expect(response.status()).toBe(200);
    await expect(page.locator('body')).toBeVisible();
});

test('Page title is present', async ({ page }) => {
    await page.goto(BASE_URL);

    expect(await page.title()).not.toBe('');
});

test('No uncaught JavaScript errors', async ({ page }) => {
    const errors = [];

    page.on('pageerror', error => {
        errors.push(error.message);
    });

    await page.goto(BASE_URL, { waitUntil: 'load' });

    expect(errors).toEqual([]);
});

test('Password input is masked', async ({ page }) => {
    await page.goto(BASE_URL);

    await expect(
        page.locator('input[type="password"]').first()
    ).toBeVisible();
});

test('Unauthorized API access is blocked', async ({ request }) => {
    const response = await request.get(
        `${BASE_URL}/api/calculations`
    );

    expect(response.status()).toBe(401);
});

test('Sensitive source code is protected', async ({ request }) => {
    const response = await request.get(
        `${BASE_URL}/server.js`
    );

    expect(response.status()).toBe(404);
});

test('Environment file is protected', async ({ request }) => {
    const response = await request.get(
        `${BASE_URL}/.env`
    );

    expect(response.status()).toBe(404);
});

test('Mobile viewport renders successfully', async ({ page }) => {
    await page.setViewportSize({
        width: 390,
        height: 844
    });

    await page.goto(BASE_URL);

    await expect(page.locator('body')).toBeVisible();
});