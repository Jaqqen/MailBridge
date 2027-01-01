import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, readdir, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import test, {type TestContext} from 'node:test';
import express from 'express';
import {createAuthClient} from '../../auth/msauth.ts';
import {loadAuthConfig} from '../../auth/msauthConfig.ts';
import {createSessionMiddleware} from '../../auth/session.ts';
import {createMsAuthRouter} from './msauthRouter.ts';
import {loginNameHintField} from './msauthRouterField.ts';
import {Path} from './msauthRouterPaths.ts';

const loginHint = 'alice+mail@example.com';

async function fixture(t: TestContext) {
    const directory = await mkdtemp(path.join(tmpdir(), 'mailbridge-login-'));
    const sessions = path.join(directory, 'sessions');
    const cache = path.join(directory, 'cache');
    const config = loadAuthConfig({
        MS_CLIENT_ID: '11111111-1111-4111-8111-111111111111',
        MS_CLIENT_SECRET: 'test-client-secret',
        MS_CACHE_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
        SESSION_SECRET: randomBytes(32).toString('base64'),
    });
    const app = express();
    app.set('trust proxy', 'loopback');
    app.set('view engine', 'ejs');
    app.use(express.urlencoded({extended: false}));
    app.use(Path.fullRoot, createSessionMiddleware(config.sessionSecret, sessions), createMsAuthRouter(() => config, cache));
    const server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(async () => {
        await server[Symbol.asyncDispose]();
        await rm(directory, {recursive: true, force: true});
    });
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const origin = `http://127.0.0.1:${address.port}`;

    // Keep the local browser requests real and intercept MSAL's outbound token request.
    const browser = globalThis.fetch;
    const tokenRequests: URLSearchParams[] = [];
    let tokenResponse = Response.json({error: 'invalid_grant', error_description: 'private-detail'}, {status: 400});
    t.mock.method(globalThis, 'fetch', async (url: string, options: RequestInit) => {
        assert.equal(url.split('?')[0], config.authority + '/oauth2/v2.0/token');
        tokenRequests.push(new URLSearchParams(String(options.body)));
        return tokenResponse.clone();
    });

    function request(route: string, cookie = '', email?: string, protocol = 'https') {
        return browser(origin + route, {
            method: email ? 'POST' : 'GET',
            body: email ? new URLSearchParams({[loginNameHintField]: email}) : undefined,
            headers: {cookie, 'X-Forwarded-Proto': protocol},
            redirect: 'manual',
        });
    }

    async function start() {
        const response = await request(Path.fullRoot, '', loginHint);
        await response.text();
        assert.equal(response.status, 303);
        const url = new URL(response.headers.get('location')!);
        const params = url.searchParams;
        const state = params.get('state');
        assert.ok(state);
        return {url, params, state, cookie: sessionCookie(response)};
    }

    function issueTokens(nonce: string) {
        const encode = (data: object) => Buffer.from(JSON.stringify(data)).toString('base64url');
        const claims = {oid: 'alice', tid: 'tenant', aud: config.clientId, preferred_username: loginHint, nonce};
        tokenResponse = Response.json({
            token_type: 'Bearer',
            expires_in: 3600,
            scope: 'User.Read Mail.Read',
            client_info: encode({uid: 'alice', utid: 'tenant'}),
            id_token: `${encode({alg: 'RS256'})}.${encode(claims)}.fixture`,
            access_token: 'private-access-token',
            refresh_token: 'private-refresh-token',
        });
    }

    return {request, start, issueTokens, tokenRequests, config, sessions, cache};
}

function sessionCookie(response: Response) {
    const cookie = response.headers.get('set-cookie')?.split(';')[0];
    assert.ok(cookie?.startsWith('mailbridge.sid='));
    return cookie;
}

test('the callback is mounted under /msauth exactly once', async (t) => {
    const {request} = await fixture(t);
    assert.equal((await request('/callback')).status, 404);
    assert.equal((await request('/msauth/msauth/callback')).status, 404);
    // The correct route handles the request and rejects the missing state.
    assert.equal((await request('/msauth/callback')).status, 400);
});

test('Microsoft sign-in binds the PKCE exchange to the session and persists the MSAL account', async (t) => {
    const {start, request, issueTokens, tokenRequests, config, sessions, cache} = await fixture(t);
    const {url, params, state, cookie} = await start();
    assert.equal(url.origin + url.pathname, config.authority + '/oauth2/v2.0/authorize');
    assert.equal(params.get('login_hint'), loginHint);
    assert.equal(params.get('redirect_uri'), 'https://localhost:8443/msauth/callback');
    assert.equal(params.get('response_mode'), 'query');
    assert.equal(params.get('code_challenge_method'), 'S256');
    assert.equal(params.has('code_verifier'), false);
    assert.ok(params.get('nonce'));
    issueTokens(params.get('nonce')!);

    const callback = Path.fullCallback + '?state=' + state + '&code=test-code';
    const result = await request(callback, cookie);
    // Express can send redirect headers before the session write finishes.
    await result.text();
    assert.equal(result.status, 303);
    assert.equal(result.headers.get('location'), '/msauth');
    const signedIn = sessionCookie(result);
    assert.notEqual(signedIn, cookie);
    const [exchange] = tokenRequests;
    assert.ok(exchange);
    assert.equal(exchange.get('code'), 'test-code');
    assert.equal(exchange.get('redirect_uri'), config.redirectUri);
    const verifier = exchange.get('code_verifier');
    assert.ok(verifier);
    assert.equal(createHash('sha256').update(verifier).digest('base64url'), params.get('code_challenge'));

    const page = await request(Path.fullRoot, signedIn);
    assert.match(await page.text(), /Microsoft account connected/);
    assert.doesNotMatch(await (await request(Path.fullRoot, cookie)).text(), /Microsoft account connected/);
    assert.equal((await request(callback, cookie)).status, 400);
    assert.equal(tokenRequests.length, 1);
    const files = await readdir(sessions);
    assert.equal(files.length, 1);
    const session = JSON.parse(await readFile(path.join(sessions, files[0]!), 'utf8'));
    assert.equal(session.pendingLogin, undefined);
    assert.deepEqual(Object.keys(session.account).sort(), ['environment', 'homeAccountId']);
    assert.doesNotMatch(JSON.stringify(session), /private-|test-code|codeVerifier/);
    const restored = createAuthClient(config, session.account, cache).getTokenCache();
    assert.equal((await restored.getAllAccounts())[0]?.homeAccountId, 'alice.tenant');
    assert.match(restored.serialize(), /private-access-token/);
});

test('invalid input, mismatched state and denied consent never reach the token endpoint', async (t) => {
    const {start, request, tokenRequests} = await fixture(t);
    assert.equal((await request(Path.fullRoot, '', 'invalid')).status, 400);
    assert.equal((await request(Path.fullRoot, '', loginHint, 'http')).status, 400);
    const {state, cookie} = await start();
    const other = await start();
    assert.notEqual(other.state, state);
    const path = Path.fullCallback + '?state=' + state;
    assert.equal((await request(path + '&code=test', other.cookie)).status, 400);
    assert.equal((await request(Path.fullCallback + '?code=test', cookie)).status, 400);
    const denied = await request(path + '&error=access_denied&error_description=private-detail', cookie);
    assert.equal(denied.status, 400);
    assert.doesNotMatch(await denied.text(), /private-detail/);
    assert.equal((await request(path + '&code=test', cookie)).status, 400);
    assert.equal((await request(Path.fullCallback + '?state=' + other.state, other.cookie)).status, 400);
    assert.equal(tokenRequests.length, 0);
});

test('failed token exchange and nonce mismatch leave no signed-in session or reusable state', async (t) => {
    const {start, request, tokenRequests, issueTokens, cache} = await fixture(t);
    for (const failure of ['provider-error', 'bad-nonce']) {
        const {state, cookie} = await start();
        if (failure === 'bad-nonce') issueTokens('wrong-nonce');
        const callback = Path.fullCallback + '?state=' + state + '&code=test-code';
        const result = await request(callback, cookie);
        assert.equal(result.status, 502);
        assert.doesNotMatch(await result.text(), /private-|test-code|Microsoft account connected/);
        assert.equal((await request(callback, cookie)).status, 400);
    }
    assert.equal(tokenRequests.length, 2);
    await assert.rejects(readdir(cache), {code: 'ENOENT'});
});

test('simultaneous callbacks can redeem a pending login only once', async (t) => {
    const {start, request, tokenRequests} = await fixture(t);
    const {state, cookie} = await start();
    const callback = Path.fullCallback + '?state=' + state + '&code=test-code';
    const responses = await Promise.all([request(callback, cookie), request(callback, cookie)]);
    assert.equal(tokenRequests.length, 1);
    assert.deepEqual(responses.map(response => response.status).sort(), [400, 502]);
});

test('a failed encrypted cache write cannot establish a signed-in session', async (t) => {
    const {start, request, issueTokens, cache} = await fixture(t);
    const {state, params, cookie} = await start();
    issueTokens(params.get('nonce')!);
    await writeFile(cache, 'blocked');
    const response = await request(Path.fullCallback + '?state=' + state + '&code=test-code', cookie);
    assert.equal(response.status, 502);
    assert.doesNotMatch(await response.text(), /private-|test-code|Microsoft account connected/);
    assert.doesNotMatch(await (await request(Path.fullRoot, cookie)).text(), /Microsoft account connected/);
});
