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

const http = require('node:http');
const { stmts } = require('../database');
const scanner = require('../scanner');

describe('HTTP TRACE check', () => {
    let server;
    let url;

    beforeAll(async () => {
        server = http.createServer((req, res) => {
            res.writeHead(200, { 'Content-Type': req.method === 'TRACE' ? 'message/http' : 'text/html' });
            res.end(req.method === 'TRACE'
                ? `TRACE ${req.url} HTTP/1.1\r\nUser-Agent: ${req.headers['user-agent']}\r\n`
                : '<html><body>ok</body></html>');
        });
        await new Promise((r) => server.listen(0, '127.0.0.1', r));
        url = `http://127.0.0.1:${server.address().port}/`;
    });

    afterAll(() => new Promise((r) => server.close(r)));

    it('sends TRACE (which fetch() refuses) and reports an echoing server', async () => {
        stmts.insertVuln.run.mockClear();
        await scanner.checkHttpMethods('trace-1', url);
        const found = stmts.insertVuln.run.mock.calls.map((c) => c[0]).find((v) => v.type === 'http_method_abuse');
        expect(found).toBeDefined();
        expect(found.title).toMatch(/TRACE/);
    });
});
