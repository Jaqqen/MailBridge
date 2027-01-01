import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, readdir, rm, stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import test, {type TestContext} from 'node:test';
import express from 'express';
import {createSessionMiddleware, saveAuthenticatedAccount, savePendingLogin} from './session.ts';

async function fixture(t: TestContext) {
    const directory = await mkdtemp(path.join(tmpdir(), 'mailbridge-sessions-'));
    t.after(() => rm(directory, {recursive: true, force: true}));
    const secret = randomBytes(32).toString('base64');

    async function startServer() {
        const app = express();
        app.set('trust proxy', 'loopback');
        app.use(createSessionMiddleware(secret, directory));
        app.post('/pending', (req, res, next) => {
            // Fixed values make leaks into Set-Cookie easy to detect. The router
            // tests exercise the real PKCE verifier and challenge together.
            savePendingLogin(req, {state: 'test-state', nonce: 'test-nonce', codeVerifier: 'test-verifier'})
                .then(() => res.sendStatus(204), next);
        });
        app.post('/account', (req, res, next) => {
            const account = {homeAccountId: 'alice.tenant', environment: 'login.windows.net', name: 'Alice'};
            saveAuthenticatedAccount(req, account).then(() => res.sendStatus(204), next);
        });
        app.get('/', (req, res) => {
            res.json({account: req.session.account, pending: req.session.pendingLogin?.state});
        });
        const server = app.listen(0, '127.0.0.1');
        await once(server, 'listening');
        t.after(() => server[Symbol.asyncDispose]());
        const address = server.address();
        assert.ok(address && typeof address === 'object');
        const origin = `http://127.0.0.1:${address.port}`;

        return async (route: string, cookie = '', protocol = 'https') => {
            const response = await fetch(origin + route, {
                method: route === '/' ? 'GET' : 'POST',
                headers: {cookie, 'X-Forwarded-Proto': protocol},
            });
            assert.ok(response.ok, await response.clone().text());
            return response;
        };
    }
    return {directory, startServer};
}

function sessionCookie(response: Response) {
    const header = response.headers.get('set-cookie');
    assert.ok(header);
    const [cookie] = header.split(';');
    assert.ok(cookie);
    return cookie;
}

test('signed cookies isolate browser sessions and restore pending logins from disk', async (t) => {
    const {directory, startServer} = await fixture(t);
    const request = await startServer();
    assert.equal((await request('/')).headers.get('set-cookie'), null);
    assert.deepEqual(await readdir(directory), []);
    const response = await request('/pending');
    const cookie = sessionCookie(response);
    const header = response.headers.get('set-cookie')!;
    assert.match(header, /^mailbridge\.sid=s%3A/);
    assert.match(header, /; Secure/);
    assert.match(header, /; HttpOnly/);
    assert.match(header, /; SameSite=Lax/);
    assert.doesNotMatch(header, /test-state|test-verifier/);
    assert.equal((await stat(directory)).mode & 0o777, 0o700);
    const restarted = await startServer();
    assert.deepEqual(await (await restarted('/', cookie)).json(), {pending: 'test-state'});
    assert.deepEqual(await (await restarted('/')).json(), {});
    assert.deepEqual(await (await restarted('/', cookie + 'x')).json(), {});
    assert.equal((await request('/pending', '', 'http')).headers.get('set-cookie'), null);
});

test('sign-in rotates the session ID and saves only the account reference', async (t) => {
    const {startServer} = await fixture(t);
    const request = await startServer();
    const initial = sessionCookie(await request('/pending'));
    const otherBrowser = sessionCookie(await request('/pending'));
    const authenticated = sessionCookie(await request('/account', initial));
    assert.notEqual(initial, authenticated);
    assert.deepEqual(await (await request('/', initial)).json(), {});
    assert.deepEqual(await (await request('/', otherBrowser)).json(), {pending: 'test-state'});
    const restarted = await startServer();
    assert.deepEqual(await (await restarted('/', authenticated)).json(), {
        account: {homeAccountId: 'alice.tenant', environment: 'login.windows.net'},
    });
});

test('pending logins expire in ten minutes and later writes preserve the 30-day deadline', async (t) => {
    const start = Date.UTC(2026, 0, 1);
    t.mock.timers.enable({apis: ['Date'], now: start});
    const {startServer} = await fixture(t);
    const request = await startServer();
    const signedIn = await request('/account');
    const cookie = sessionCookie(signedIn);
    const deadline = start + 30 * 24 * 60 * 60 * 1000;
    const expires = 'Expires=' + new Date(deadline).toUTCString();
    assert.ok(signedIn.headers.get('set-cookie')?.includes(expires));
    t.mock.timers.setTime(start + 86400000);
    const updated = await request('/pending', cookie);
    assert.ok(updated.headers.get('set-cookie')?.includes(expires));
    assert.equal((await (await request('/', cookie)).json()).pending, 'test-state');
    t.mock.timers.setTime(start + 86400000 + 10 * 60 * 1000);
    assert.equal((await (await request('/', cookie)).json()).pending, undefined);
    t.mock.timers.setTime(deadline - 1);
    assert.ok((await (await request('/', cookie)).json()).account);
    t.mock.timers.setTime(deadline);
    assert.deepEqual(await (await request('/', cookie)).json(), {});
});
