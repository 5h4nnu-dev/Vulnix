jest.mock('../database', () => {
    const run = jest.fn();
    return {
        db: { prepare: () => ({ run: jest.fn(), get: jest.fn(), all: jest.fn(() => []) }), pragma: jest.fn(), exec: jest.fn() },
        stmts: {
            insertScan: { run },
            getScan: { get: jest.fn() },
            listScans: { all: jest.fn(() => []) },
            countScans: { get: jest.fn(() => ({ count: 0 })) },
            updateScanProgress: { run },
            updateScanStatus: { run },
            updateScanRunning: { run },
            completeScan: { run },
            failScan: { run },
            deleteScan: { run },
            insertVuln: { run },
            getVulns: { all: jest.fn(() => []) },
            updateVulnAi: { run },
            insertEvent: { run },
            getEvents: { all: jest.fn(() => []) },
            insertAiPayload: { run },
            getAiPayloads: { all: jest.fn(() => []) },
            insertPiTest: { run },
            getPiTests: { all: jest.fn(() => []) },
            insertAgentStep: { run },
            getAgentSteps: { all: jest.fn(() => []) },
            statsSummary: { get: jest.fn(() => ({})) },
            topVulnTypes: { all: jest.fn(() => []) },
            recentScans: { all: jest.fn(() => []) },
            recentVulns: { all: jest.fn(() => []) },
        },
    };
});

// Authentication-bypass detection (SQL injection in a login query).
const http = require('node:http');
const { stmts } = require('../database');
const scanner = require('../scanner');

function listen(handler) {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }));
    });
}

function readBody(req) {
    return new Promise((resolve) => {
        let b = '';
        req.on('data', (c) => (b += c));
        req.on('end', () => resolve(b));
    });
}

const bypassFindings = () => stmts.insertVuln.run.mock.calls
    .map((c) => c[0]).filter((v) => v.title && v.title.includes('Authentication Bypass'));

describe('authentication-bypass probe', () => {
    beforeEach(() => stmts.insertVuln.run.mockClear());

    it('detects a JSON login that returns a token for \' OR 1=1--', async () => {
        // Juice-Shop-like: admin'-- is refused (no such user), but ' OR 1=1--
        // selects the first row and returns a JWT.
        const { server, url } = await listen(async (req, res) => {
            const body = JSON.parse((await readBody(req)) || '{}');
            if (typeof body.email === 'string' && /' OR 1=1--/.test(body.email)) {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end('{"authentication":{"token":"eyJhbGciOi.header.sig"}}');
                return;
            }
            res.writeHead(401); res.end('{"error":"invalid"}');
        });
        try {
            await scanner.checkAuthBypass('ab-1', new URL(`${url}/rest/user/login`));
            expect(bypassFindings()).toHaveLength(1);
            expect(bypassFindings()[0].payload).toContain('OR 1=1');
        } finally { server.close(); }
    });

    it('detects a form login (uid/passw) that sets a session cookie on bypass', async () => {
        const { server, url } = await listen(async (req, res) => {
            const body = new URLSearchParams(await readBody(req));
            const uid = body.get('uid') || '';
            if (uid.includes("'")) {
                res.writeHead(302, { 'Set-Cookie': 'JSESSIONID=abc; Path=/', Location: '/dashboard' });
                res.end();
                return;
            }
            res.writeHead(401); res.end('Login failed');
        });
        try {
            await scanner.checkAuthBypass('ab-2', new URL(`${url}/login`));
            expect(bypassFindings()).toHaveLength(1);
        } finally { server.close(); }
    });

    it('does not flag a login that refuses every credential', async () => {
        const { server, url } = await listen((req, res) => { res.writeHead(401); res.end('{"error":"invalid"}'); });
        try {
            await scanner.checkAuthBypass('ab-3', new URL(`${url}/login`));
            expect(bypassFindings()).toHaveLength(0);
        } finally { server.close(); }
    });

    it('does not flag a login that returns 200 for everything (no real auth gate)', async () => {
        const { server, url } = await listen((req, res) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{"ok":true}');
        });
        try {
            await scanner.checkAuthBypass('ab-4', new URL(`${url}/login`));
            expect(bypassFindings()).toHaveLength(0);
        } finally { server.close(); }
    });
});
