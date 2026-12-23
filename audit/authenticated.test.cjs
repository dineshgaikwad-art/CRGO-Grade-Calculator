const { test, before } = require('node:test');
const assert = require('node:assert/strict');

const BASE_URL =
    process.env.AUDIT_BASE_URL || 'http://127.0.0.1:8091';

const ADMIN_EMAIL = process.env.ADMIN_INIT_EMAIL;
const ADMIN_PASSWORD = process.env.ADMIN_INIT_PASSWORD;

const PASSWORD = 'AuditTest@2026#Secure';
const NEW_PASSWORD = 'AuditUpdated@2026#Secure';

let adminToken;
let fullToken;
let limitedToken;
let secondToken;

let fullUser;
let limitedUser;

const domain = ADMIN_EMAIL?.split('@')[1] || 'example.com';

const fullEmail = `audit.full@${domain}`;
const limitedEmail = `audit.limited@${domain}`;
const secondEmail = `audit.second@${domain}`;

async function request(path, method = 'GET', body, token) {
    const headers = {
        'Content-Type': 'application/json'
    };

    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    const response = await fetch(`${BASE_URL}${path}`, {
        method,
        headers,
        signal: AbortSignal.timeout(15000),
        ...(body !== undefined
            ? { body: JSON.stringify(body) }
            : {})
    });

    const data = await response.json().catch(() => ({}));

    return {
        status: response.status,
        data,
        headers: response.headers
    };
}

async function login(email, password) {
    return request('/api/auth/login', 'POST', {
        email,
        password
    });
}

async function createUser(name, email, role, password = PASSWORD) {
    return request('/api/admin/users', 'POST', {
        name,
        email,
        password,
        role,
        business_unit: 'AUDIT',
        department: 'IT'
    }, adminToken);
}

before(async () => {
    assert.equal(BASE_URL, 'http://127.0.0.1:8091');

    assert.ok(ADMIN_EMAIL, 'Missing test admin email');
    assert.ok(ADMIN_PASSWORD, 'Missing test admin password');

    const admin = await login(ADMIN_EMAIL, ADMIN_PASSWORD);

    assert.equal(admin.status, 200);
    adminToken = admin.data.token;

    const full = await createUser(
        'Audit Full User', fullEmail, 'full'
    );

    const limited = await createUser(
        'Audit Limited User', limitedEmail, 'limited'
    );

    const second = await createUser(
        'Audit Second User', secondEmail, 'full'
    );

    assert.equal(full.status, 201);
    assert.equal(limited.status, 201);
    assert.equal(second.status, 201);

    fullUser = full.data;
    limitedUser = limited.data;

    const fullLogin = await login(fullEmail, PASSWORD);
    const limitedLogin = await login(limitedEmail, PASSWORD);
    const secondLogin = await login(secondEmail, PASSWORD);

    assert.equal(fullLogin.status, 200);
    assert.equal(limitedLogin.status, 200);
    assert.equal(secondLogin.status, 200);

    fullToken = fullLogin.data.token;
    limitedToken = limitedLogin.data.token;
    secondToken = secondLogin.data.token;
});

// 1. Admin authentication
test('Admin can access user management', async () => {
    const res = await request(
        '/api/admin/users', 'GET', undefined, adminToken
    );

    assert.equal(res.status, 200);
});

// 2. Full user authorization
test('Full user cannot access admin endpoints', async () => {
    const res = await request(
        '/api/admin/users', 'GET', undefined, fullToken
    );

    assert.equal(res.status, 403);
});

// 3. Limited user authorization
test('Limited user cannot access admin endpoints', async () => {
    const res = await request(
        '/api/admin/users', 'GET', undefined, limitedToken
    );

    assert.equal(res.status, 403);
});

// 4. Unauthorized account creation
test('Full user cannot create admin accounts', async () => {
    const res = await request('/api/admin/users', 'POST', {
        name: 'Unauthorized Admin',
        email: `unauthorized@${domain}`,
        password: PASSWORD,
        role: 'admin'
    }, fullToken);

    assert.equal(res.status, 403);
});

// 5. Weak password enforcement
test('Reject weak passwords', async () => {
    const res = await createUser(
        'Weak Password User',
        `weak@${domain}`,
        'full',
        'a'
    );

    assert.equal(res.status, 400);
});

// 6. Duplicate account protection
test('Reject duplicate user email', async () => {
    const res = await createUser(
        'Duplicate User', fullEmail, 'full'
    );

    assert.equal(res.status, 409);
});

// 7. SQL injection protection
test('Reject SQL injection in login', async () => {
    const res = await login(
        "' OR 1=1 --",
        'InvalidPassword'
    );

    assert.equal(res.status, 401);
    assert.ok(!res.data.token);
});

// 8. Limited calculation access
test('Limited user cannot save calculations', async () => {
    const res = await request('/api/calculations', 'POST', {
        coreWt: 2000,
        nll: 2400,
        flux: 1.7,
        freq: 50
    }, limitedToken);

    assert.equal(res.status, 403);
});

// 9. Valid engineering calculation
test('Full user can save a valid calculation', async () => {
    const res = await request('/api/calculations', 'POST', {
        refNo: 'AUDIT-VALID-001',
        coreWt: 2000,
        nll: 2400,
        flux: 1.7,
        freq: 50
    }, fullToken);

    assert.equal(res.status, 201);
    assert.ok(res.data.grade);
    assert.ok(Number.isFinite(res.data.wkg));
});

// 10. Negative core weight
test('Reject negative core weight', async () => {
    const res = await request('/api/calculations', 'POST', {
        coreWt: -2000,
        nll: 2400
    }, fullToken);

    assert.equal(res.status, 400);
});

// 11. Negative no-load loss
test('Reject negative no-load loss', async () => {
    const res = await request('/api/calculations', 'POST', {
        coreWt: 2000,
        nll: -2400
    }, fullToken);

    assert.equal(res.status, 400);
});

// 12. Zero core weight
test('Reject zero core weight', async () => {
    const res = await request('/api/calculations', 'POST', {
        coreWt: 0,
        nll: 2400
    }, fullToken);

    assert.equal(res.status, 400);
});

// 13. Calculation manipulation
test('Server recomputes manipulated calculation results', async () => {
    const res = await request('/api/calculations', 'POST', {
        coreWt: 2000,
        nll: 2400,
        flux: 1.7,
        freq: 50,
        grade: 'MANIPULATED',
        wkg: -999,
        bf: -999
    }, fullToken);

    assert.equal(res.status, 201);
    assert.notEqual(res.data.grade, 'MANIPULATED');
    assert.ok(res.data.wkg > 0);
    assert.ok(res.data.bf > 0);
});

// 14. User data isolation
test('Users cannot read another user calculation history', async () => {
    const res = await request(
        '/api/calculations', 'GET', undefined, secondToken
    );

    assert.equal(res.status, 200);

    assert.ok(
        !res.data.calculations.some(
            row => row.ref_no === 'AUDIT-VALID-001'
        )
    );
});

// 15. Unauthorized calculation deletion
test('Full user cannot delete calculations', async () => {
    const res = await request(
        '/api/calculations/delete',
        'POST',
        { id: 1 },
        fullToken
    );

    assert.equal(res.status, 403);
});

// 16. Limited AI access
test('Limited user cannot access AI extraction', async () => {
    const res = await request('/api/extract-diagram', 'POST', {
        imageBase64: 'AAAA',
        mimeType: 'image/png'
    }, limitedToken);

    assert.equal(res.status, 403);
});

// 17. Token tampering
test('Reject tampered authentication token', async () => {
    const res = await request(
        '/api/auth/me',
        'GET',
        undefined,
        fullToken + 'invalid'
    );

    assert.equal(res.status, 401);
});

// 18. Password change and session revocation
test('Password change revokes previous session', async () => {
    const res = await request('/api/admin/users/update', 'POST', {
        id: fullUser.id,
        name: fullUser.name,
        email: fullEmail,
        role: 'full',
        password: NEW_PASSWORD,
        is_active: true,
        business_unit: 'AUDIT',
        department: 'IT'
    }, adminToken);

    assert.equal(res.status, 200);

    const oldSession = await request(
        '/api/auth/me', 'GET', undefined, fullToken
    );

    assert.equal(oldSession.status, 401);

    const newSession = await login(fullEmail, NEW_PASSWORD);

    assert.equal(newSession.status, 200);
    fullToken = newSession.data.token;
});

// 19. Disabled account protection
test('Disabling account invalidates existing token', async () => {
    const res = await request('/api/admin/users/toggle', 'PATCH', {
        id: limitedUser.id,
        is_active: false
    }, adminToken);

    assert.equal(res.status, 200);

    const oldSession = await request(
        '/api/auth/me', 'GET', undefined, limitedToken
    );

    assert.equal(oldSession.status, 401);

    const disabledLogin = await login(limitedEmail, PASSWORD);

    assert.equal(disabledLogin.status, 403);
});

// 20. Login rate limiting
test('Repeated failed login attempts are rate limited', async () => {
    const email = `ratelimit@${domain}`;

    for (let i = 0; i < 5; i++) {
        const res = await login(email, 'IncorrectPassword');
        assert.equal(res.status, 401);
    }

    const blocked = await login(email, 'IncorrectPassword');

    assert.equal(blocked.status, 429);
    assert.ok(blocked.headers.get('retry-after'));
});

// 21. Audit logging
test('Administrative security events are recorded', async () => {
    const res = await request(
        '/api/admin/audit-logs', 'GET', undefined, adminToken
    );

    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.data.logs));

    assert.ok(
        res.data.logs.some(log => log.action === 'user_create')
    );

    assert.ok(
        res.data.logs.some(log => log.action === 'user_update')
    );
});