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

// Regressions found by scanning Acunetix vulnweb test sites (ASP/ASP.NET).
const http = require('node:http');
const { stmts } = require('../database');
const scanner = require('../scanner');

function listen(handler) {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }));
    });
}
const findings = (type) => stmts.insertVuln.run.mock.calls.map((c) => c[0]).filter((v) => v.type === type);

describe('scanBodyForDisclosure', () => {
    it('flags a SQL Server login-failure / DB username leak', () => {
        expect(scanner.scanBodyForDisclosure("Error: Login failed for user 'acunetix'.")).toEqual(
            expect.arrayContaining([expect.stringMatching(/SQL Server/)]));
    });
    it('flags an ASP.NET detailed error page and a PHP path leak', () => {
        expect(scanner.scanBodyForDisclosure("Server Error in '/app' Application. foo")).not.toHaveLength(0);
        expect(scanner.scanBodyForDisclosure('Fatal error: x in /var/www/html/db.php on line 42')).not.toHaveLength(0);
    });
    it('does not flag benign content', () => {
        expect(scanner.scanBodyForDisclosure('<html><body>Welcome to our shop</body></html>')).toHaveLength(0);
    });
});

describe('vulnweb-style misconfiguration detection', () => {
    beforeEach(() => stmts.insertVuln.run.mockClear());

    it('flags X-AspNet-Version and a verbose error body', async () => {
        const { server, url } = await listen((req, res) => {
            res.writeHead(500, { 'Content-Type': 'text/html', 'X-AspNet-Version': '2.0.50727', 'X-Powered-By': 'ASP.NET' });
            res.end("<html><body>Login failed for user 'acunetix'.</body></html>");
        });
        try {
            await scanner.checkSecurityHeaders('vw-1', url);
            expect(findings('info_disclosure').map((v) => v.title)).toEqual(expect.arrayContaining([
                expect.stringMatching(/x-aspnet-version/),
                'Verbose Error / Information Disclosure',
            ]));
        } finally { server.close(); }
    });

    it('still catches an insecure session cookie masked by the scan cookie jar', async () => {
        // The server sets its session cookie only on the first (cookieless)
        // request, like classic ASP/PHP — the jar would otherwise hide it.
        const { server, url } = await listen((req, res) => {
            const headers = { 'Content-Type': 'text/html' };
            if (!req.headers.cookie) headers['Set-Cookie'] = 'ASPSESSIONID=abc123; path=/';
            res.writeHead(200, headers);
            res.end('<html><body>ok</body></html>');
        });
        try {
            await scanner.runDeterministic('vw-2', url, {
                checkHeaders: true, checkCors: false, checkSqlInjection: false, checkXss: false,
                checkOpenRedirect: false, checkCommandInjection: false, checkPathTraversal: false,
                checkSsrf: false, checkPromptInjection: false, checkApiEndpoints: false,
                checkHttpMethods: false, checkRateLimit: false, checkSensitiveFiles: false,
            }, []);
            expect(findings('insecure_cookie').map((v) => v.title)).toEqual(
                expect.arrayContaining([expect.stringMatching(/ASPSESSIONID.*Missing/)]));
        } finally { server.close(); }
    });
});
