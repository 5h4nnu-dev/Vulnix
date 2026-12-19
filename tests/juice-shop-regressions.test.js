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

// Regressions found by scanning OWASP Juice Shop locally.
const http = require('node:http');
const { stmts } = require('../database');
const scanner = require('../scanner');
const { discoverEndpoints } = require('../recon');

function listen(handler) {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }));
    });
}

const found = (type) => stmts.insertVuln.run.mock.calls.map((c) => c[0]).filter((v) => v.type === type);

describe('Juice Shop regressions', () => {
    beforeEach(() => stmts.insertVuln.run.mockClear());

    it('confirms SQLite errors that do not echo the input via a quote toggle', async () => {
        // Mimics Juice Shop's product search: an unbalanced quote raises an
        // HTML-escaped SQLITE_ERROR that never repeats the payload.
        const { server, url } = await listen((req, res) => {
            const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
            const quotes = (q.match(/'/g) || []).length;
            if (quotes % 2 === 1) {
                res.writeHead(500, { 'Content-Type': 'text/html' });
                res.end('<title>Error: SQLITE_ERROR: incomplete input</title>');
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{"status":"success","data":[]}');
        });
        try {
            await scanner.checkSqlInjection('jx-1', `${url}/rest/products/search?q=apple`, 5);
            const sqli = found('sql_injection');
            expect(sqli).toHaveLength(1);
            expect(sqli[0].evidence).toMatch(/quote toggle/);
        } finally {
            server.close();
        }
    });

    it('does not report SQLi when a lone quote and a balanced pair both error', async () => {
        const { server, url } = await listen((req, res) => {
            const q = new URL(req.url, 'http://x').searchParams.get('q') || '';
            res.writeHead(q.includes("'") ? 500 : 200, { 'Content-Type': 'text/html' });
            res.end(q.includes("'") ? 'SQLITE_ERROR: rejected' : 'ok');
        });
        try {
            await scanner.checkSqlInjection('jx-2', `${url}/s?q=a`, 5);
            expect(found('sql_injection')).toHaveLength(0);
        } finally {
            server.close();
        }
    });

    it('ignores a prompt-injection canary that is only echoed URL-encoded in an error page', async () => {
        const { server, url } = await listen((req, res) => {
            res.writeHead(500, { 'Content-Type': 'text/html' });
            res.end(`<title>Error: Unexpected path: ${req.url}</title>`);
        });
        try {
            await scanner.checkPromptInjection('jx-3', `${url}/rest/chat`);
            expect(found('prompt_injection')).toHaveLength(0);
        } finally {
            server.close();
        }
    });

    it('ranks endpoints with known parameters ahead of parameterless routes', async () => {
        const html = '<script>const a="/search", b="/login", c="/basket", d="/rest/products/search?q=x";</script>';
        const r = await discoverEndpoints('http://127.0.0.1:9/', html, async () => null, { maxScripts: 0 });
        expect(r.endpoints[0].path).toBe('/rest/products/search');
    });
});
