/**
 * Fallback discovery in recon.js: when a target's homepage errors (>= 400) or
 * yields no scannable surface, the engine still reaches the site via framework-
 * aware common-path probing (IIS/ASP(.NET), PHP). Regression for Acunetix
 * vulnweb sites (testasp/testaspnet) whose DB-backed root returns HTTP 500.
 */
const http = require('http');
const { runRecon, probeCommonPaths, frameworkCommonPaths } = require('../recon');

function listen(handler) {
    return new Promise((resolve) => {
        const server = http.createServer((req, res) => { server.n = (server.n || 0) + 1; handler(req, res); });
        server.listen(0, '127.0.0.1', () => resolve({
            server, url: `http://127.0.0.1:${server.address().port}`,
            get requests() { return server.n || 0; }, close: () => new Promise((r) => server.close(r)),
        }));
    });
}

describe('frameworkCommonPaths', () => {
    it('returns ASP/ASPX paths for an IIS/ASP.NET backend', () => {
        const p = frameworkCommonPaths({ Server: 'Microsoft-IIS/8.5', 'X-Powered-By': 'ASP.NET' }, '');
        expect(p).toEqual(expect.arrayContaining(['/login.asp', '/Default.aspx']));
    });
    it('returns PHP paths for a PHP backend and nothing for a plain static host', () => {
        expect(frameworkCommonPaths({ 'X-Powered-By': 'PHP/8.2' }, '')).toEqual(expect.arrayContaining(['/login.php']));
        expect(frameworkCommonPaths({ Server: 'nginx' }, '<html>hi</html>')).toEqual([]);
    });
});

describe('probeCommonPaths', () => {
    it('returns discovered forms and skips 4xx/5xx pages', async () => {
        const srv = await listen((req, res) => {
            const path = new URL(req.url, 'http://x').pathname;
            if (path === '/login.asp') {
                res.writeHead(200, { 'Content-Type': 'text/html' });
                res.end('<form action="/login.asp" method="post"><input name="tfUName"><input name="tfUPass"></form>');
            } else { res.writeHead(500); res.end('err'); }
        });
        try {
            const r = await probeCommonPaths(srv.url, (u, o, t) => fetch(u, o), { paths: ['/login.asp', '/search.asp'], maxProbes: 5 });
            expect(r.forms.map((f) => f.path)).toContain('/login.asp');
            expect(r.forms.find((f) => f.path === '/login.asp').params).toEqual(expect.arrayContaining(['tfUName', 'tfUPass']));
            // /search.asp returned 500 -> not a surface
            expect(r.endpoints.map((e) => e.path)).not.toContain('/search.asp');
        } finally { await srv.close(); }
    });
});

describe('runRecon fallback when the homepage is broken', () => {
    it('reaches login/register forms through framework probing on a 500 root', async () => {
        const srv = await listen((req, res) => {
            const path = new URL(req.url, 'http://x').pathname;
            const H = { 'Content-Type': 'text/html', 'Server': 'Microsoft-IIS/8.5', 'X-Powered-By': 'ASP.NET' };
            if (path === '/login.asp') {
                res.writeHead(200, H); res.end('<form action="/login.asp" method="post"><input name="tfUName"><input name="tfUPass"></form>');
            } else if (path === '/') {
                res.writeHead(500, H); res.end('<html>500 - Internal server error</html>');
            } else { res.writeHead(500, H); res.end('err'); }
        });
        try {
            const r = await runRecon(srv.url, (u, o, t) => fetch(u, o), { discover: true, maxDepth: 1 });
            expect(r.status).toBe(500);
            expect(r.fallbackProbed).toBe(true);
            expect((r.forms || []).map((f) => f.path)).toContain('/login.asp');
        } finally { await srv.close(); }
    });

    it('does NOT fallback-probe a healthy page that already has surfaces', async () => {
        const srv = await listen((req, res) => {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end('<html><body><a href="/x?id=1">x</a><form action="/f"><input name="q"></form></body></html>');
        });
        try {
            const before = srv.requests;
            const r = await runRecon(srv.url, (u, o, t) => fetch(u, o), { discover: true, maxDepth: 1 });
            // Only the root fetch (+ discovery of linked page) — no common-path probing.
            expect(r.fallbackProbed).toBeFalsy();
            expect(srv.requests - before).toBeLessThanOrEqual(2);
        } finally { await srv.close(); }
    });
});
