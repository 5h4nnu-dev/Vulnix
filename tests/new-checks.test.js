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

// New detection features: JWT weaknesses, CSRF, stored XSS, authenticated login.
const http = require('node:http');
const crypto = require('node:crypto');
const { stmts } = require('../database');
const scanner = require('../scanner');

function listen(handler) {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }));
    });
}
function readBody(req) { return new Promise((r) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => r(b)); }); }
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
function hs256(header, payload, secret) {
    const si = `${b64url(header)}.${b64url(payload)}`;
    const sig = crypto.createHmac('sha256', secret).update(si).digest('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
    return `${si}.${sig}`;
}
const found = (type) => stmts.insertVuln.run.mock.calls.map((c) => c[0]).filter((v) => v.type === type);

describe('analyzeJwt', () => {
    it('flags alg:none as critical', () => {
        const t = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ user: 'admin' })}.`;
        expect(scanner.analyzeJwt(t).kind).toBe('jwt_none');
    });
    it('flags a weak HS256 secret', () => {
        const t = hs256({ alg: 'HS256', typ: 'JWT' }, { user: 'x', exp: 1 }, 'secret');
        expect(scanner.analyzeJwt(t).kind).toBe('jwt_weak_secret');
    });
    it('flags a missing exp claim', () => {
        const t = hs256({ alg: 'HS256', typ: 'JWT' }, { user: 'x' }, 'a-very-strong-unguessable-secret-value');
        expect(scanner.analyzeJwt(t).kind).toBe('jwt_no_exp');
    });
    it('returns null for a strong, expiring token', () => {
        const t = hs256({ alg: 'HS256', typ: 'JWT' }, { user: 'x', exp: 9999999999 }, 'a-very-strong-unguessable-secret-value');
        expect(scanner.analyzeJwt(t)).toBeNull();
    });
});

describe('checkCsrf', () => {
    beforeEach(() => stmts.insertVuln.run.mockClear());
    it('flags a POST form with no CSRF token', async () => {
        const { server, url } = await listen((req, res) => {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end('<form action="/transfer" method="post"><input name="amount"><input name="to"></form>');
        });
        try { await scanner.checkCsrf('c1', url); expect(found('csrf')).toHaveLength(1); }
        finally { server.close(); }
    });
    it('does not flag a form that carries a CSRF token', async () => {
        const { server, url } = await listen((req, res) => {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end('<form action="/transfer" method="post"><input name="amount"><input type="hidden" name="csrf_token" value="x"></form>');
        });
        try { await scanner.checkCsrf('c2', url); expect(found('csrf')).toHaveLength(0); }
        finally { server.close(); }
    });
});

describe('checkStoredXss', () => {
    beforeEach(() => stmts.insertVuln.run.mockClear());
    it('detects a marker stored and reflected unescaped', async () => {
        let stored = '';
        const { server, url } = await listen(async (req, res) => {
            if (req.method === 'POST') { stored = (await readBody(req)); res.writeHead(200); res.end('<form action="/" method="post"><input name="comment"></form>'); return; }
            res.writeHead(200, { 'Content-Type': 'text/html' });
            const val = new URLSearchParams(stored).get('comment') || '';
            res.end(`<form action="/" method="post"><input name="comment"></form><div>${val}</div>`);
        });
        try { await scanner.checkStoredXss('s1', url); expect(found('xss')).toHaveLength(1); }
        finally { server.close(); }
    });
    it('does not flag a form that HTML-escapes stored input', async () => {
        let stored = '';
        const esc = (s) => s.replace(/</g,'&lt;').replace(/>/g,'&gt;');
        const { server, url } = await listen(async (req, res) => {
            if (req.method === 'POST') { stored = (await readBody(req)); res.writeHead(200); res.end('<form action="/" method="post"><input name="comment"></form>'); return; }
            res.writeHead(200, { 'Content-Type': 'text/html' });
            const val = new URLSearchParams(stored).get('comment') || '';
            res.end(`<form action="/" method="post"><input name="comment"></form><div>${esc(val)}</div>`);
        });
        try { await scanner.checkStoredXss('s2', url); expect(found('xss')).toHaveLength(0); }
        finally { server.close(); }
    });
});

describe('performLogin', () => {
    it('extracts a bearer token from the login JSON response', async () => {
        const { server, url } = await listen(async (req, res) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{"authentication":{"token":"eyJhdoesnotmatter.header.sig"}}');
        });
        try {
            const r = await scanner.performLogin({ url: `${url}/login`, fields: { email: 'a', password: 'b' }, tokenJsonPath: 'authentication.token' });
            expect(r.ok).toBe(true);
            expect(r.headers.Authorization).toMatch(/^Bearer /);
        } finally { server.close(); }
    });
});
