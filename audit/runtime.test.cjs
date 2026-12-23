const { test } = require('node:test');
const assert = require('node:assert/strict');

const BASE_URL =
    process.env.AUDIT_BASE_URL || 'http://127.0.0.1:8091';

async function request(path, method = 'GET', body, token) {
    const headers = {
        'Content-Type': 'application/json'
    };

    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    return fetch(`${BASE_URL}${path}`, {
        method,
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(10000),
        ...(body !== undefined
            ? { body: JSON.stringify(body) }
            : {})
    });
}

// 1. Application availability
test('Application health check', async () => {
    const res = await request('/healthz');
    assert.equal(res.status, 200);
});

// 2. Frontend availability
test('Frontend loads successfully', async () => {
    const res = await request('/');
    assert.equal(res.status, 200);
});

// 3. Sensitive file protection
const sensitiveFiles = [
    '/.env',
    '/server.js',
    '/package.json',
    '/package-lock.json',
    '/data/kryfs.db',
    '/data/.auth_secret',
    '/.git/config',
    '/.github/workflows/security-audit.yml'
];

for (const file of sensitiveFiles) {
    test(`Block sensitive file: ${file}`, async () => {
        const res = await request(file);
        assert.equal(res.status, 404);
    });
}

// 4. Authentication protection
test('Block unauthenticated profile access', async () => {
    const res = await request('/api/auth/me');
    assert.equal(res.status, 401);
});

test('Block invalid authentication token', async () => {
    const res = await request(
        '/api/auth/me',
        'GET',
        undefined,
        'invalid-token'
    );

    assert.equal(res.status, 401);
});

// 5. Administrative endpoint protection
const adminEndpoints = [
    '/api/admin/users',
    '/api/admin/login-logs',
    '/api/admin/audit-logs'
];

for (const endpoint of adminEndpoints) {
    test(`Block unauthorized access: ${endpoint}`, async () => {
        const res = await request(endpoint);
        assert.equal(res.status, 403);
    });
}

// 6. Calculation history protection
test('Block unauthenticated calculation history', async () => {
    const res = await request('/api/calculations');
    assert.equal(res.status, 401);
});

// 7. Unauthorized calculation creation
test('Block unauthorized calculation creation', async () => {
    const res = await request('/api/calculations', 'POST', {
        coreWt: 2000,
        nll: 2400,
        flux: 1.7,
        freq: 50
    });

    assert.equal(res.status, 401);
});

// 8. Unauthorized calculation deletion
test('Block unauthorized calculation deletion', async () => {
    const res = await request(
        '/api/calculations/delete',
        'POST',
        { id: 1 }
    );

    assert.equal(res.status, 403);
});

// 9. AI endpoint protection
test('Block unauthorized AI extraction', async () => {
    const res = await request('/api/extract-diagram', 'POST', {
        imageBase64: 'AAAA',
        mimeType: 'image/png'
    });

    assert.equal(res.status, 403);
});

// 10. Certificate protection
test('Block unauthorized certificate access', async () => {
    const res = await request('/api/cert/test.pdf');
    assert.equal(res.status, 401);
});

// 11. Login input validation
test('Reject empty login credentials', async () => {
    const res = await request('/api/auth/login', 'POST', {
        email: '',
        password: ''
    });

    assert.equal(res.status, 400);
});

test('Reject invalid password data type', async () => {
    const res = await request('/api/auth/login', 'POST', {
        email: 'audit@example.com',
        password: 12345
    });

    assert.equal(res.status, 400);
});

// 12. Invalid JSON handling
test('Reject malformed JSON', async () => {
    const res = await fetch(`${BASE_URL}/api/auth/login`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: '{"email":',
        signal: AbortSignal.timeout(10000)
    });

    assert.equal(res.status, 400);
});

// 13. Request size protection
test('Reject oversized login request', async () => {
    const res = await request('/api/auth/login', 'POST', {
        email: 'audit@example.com',
        password: 'A'.repeat(20000)
    });

    assert.equal(res.status, 413);
});

// 14. Unknown API endpoint
test('Unknown API returns 404', async () => {
    const res = await request('/api/nonexistent');
    assert.equal(res.status, 404);
});

// 15. Security response headers
test('Verify X-Content-Type-Options header', async () => {
    const res = await request('/');
    assert.equal(
        res.headers.get('x-content-type-options'),
        'nosniff'
    );
});

test('Verify Content Security Policy', async () => {
    const res = await request('/');
    assert.ok(res.headers.get('content-security-policy'));
});

test('Verify frame protection', async () => {
    const res = await request('/');

    const frame = res.headers.get('x-frame-options') || '';
    const csp = res.headers.get('content-security-policy') || '';

    assert.ok(
        /DENY|SAMEORIGIN/i.test(frame) ||
        csp.includes('frame-ancestors')
    );
});

// 16. Sensitive API caching protection
test('Authentication response must not be cached', async () => {
    const res = await request('/api/auth/me');
    const cache = res.headers.get('cache-control') || '';

    assert.ok(cache.includes('no-store'));
});