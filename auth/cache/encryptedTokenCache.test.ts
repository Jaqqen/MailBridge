import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {chmod, copyFile, mkdir, mkdtemp, readFile, readdir, rename, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {setImmediate} from 'node:timers/promises';
import test from 'node:test';
import type {TestContext} from 'node:test';
import {TokenCacheContext} from '@azure/msal-node';
import {createAuthClient, persistAuthClientCache} from '../msauth.ts';
import {loadAuthConfig} from '../msauthConfig.ts';
import type {AccountCacheIdentity} from './encryptedTokenCache.ts';

const alice = {homeAccountId: 'alice.tenant', environment: 'login.windows.net'};
const bob = {homeAccountId: 'bob.tenant', environment: 'login.windows.net'};
const clientId = '11111111-1111-4111-8111-111111111111';

function serializedCache(account: AccountCacheIdentity, scope = 'User.Read'): string {
    const accountKey = `${account.homeAccountId}-${account.environment}-tenant`;
    const tokenKey = `${accountKey}-${clientId}-${scope}`;
    return JSON.stringify({
        Account: {
            [accountKey]: {
                home_account_id: account.homeAccountId,
                environment: account.environment,
                realm: 'tenant',
                local_account_id: account.homeAccountId,
                username: `${account.homeAccountId}@example.com`,
                authority_type: 'MSSTS',
            },
        },
        AccessToken: {
            [tokenKey]: {
                home_account_id: account.homeAccountId,
                environment: account.environment,
                client_id: clientId,
                credential_type: 'AccessToken',
                secret: `private-access-token-${scope}`,
                realm: 'tenant',
                target: scope,
                cached_at: '1000000000',
                expires_on: '4000000000',
                token_type: 'Bearer',
            },
        },
        IdToken: {},
        RefreshToken: {},
        AppMetadata: {},
    });
}

async function fixture(t: TestContext) {
    const directory = await mkdtemp(path.join(tmpdir(), 'mailbridge-token-cache-'));
    t.after(() => rm(directory, {recursive: true, force: true}));
    const config = loadAuthConfig({
        MS_CLIENT_ID: clientId,
        MS_CLIENT_SECRET: 'test-client-secret',
        SESSION_SECRET: randomBytes(32).toString('base64'),
        MS_CACHE_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    });

    async function save(account: AccountCacheIdentity, scope = 'User.Read') {
        const client = createAuthClient(config);
        client.getTokenCache().deserialize(serializedCache(account, scope));
        await persistAuthClientCache(config, account, client, directory);
    }

    return {config, directory, save};
}

test('encrypted caches survive a new process and use private permissions', async (t) => {
    const {config, directory, save} = await fixture(t);
    await chmod(directory, 0o755);
    await save(alice);
    const [filename] = await readdir(directory);
    assert.match(filename!, /^[a-f0-9]{64}\.bin$/);
    const cachePath = path.join(directory, filename!);
    const encrypted = await readFile(cachePath);
    assert.equal(encrypted.includes(Buffer.from('private-access-token')), false);
    assert.equal(encrypted.includes(Buffer.from(alice.homeAccountId)), false);
    assert.equal((await stat(directory)).mode & 0o777, 0o700);
    assert.equal((await stat(cachePath)).mode & 0o777, 0o600);

    const moduleUrl = new URL('../msauth.ts', import.meta.url).href;
    const restoredAccounts = execFileSync(process.execPath, ['--input-type=module', '-e', `
        import {readFileSync} from 'node:fs';
        const {config, account, directory} = JSON.parse(readFileSync(0, 'utf8'));
        config.cacheEncryptionKey = Buffer.from(config.cacheEncryptionKey, 'base64');
        const {createAuthClient} = await import(${JSON.stringify(moduleUrl)});
        const accounts = await createAuthClient(config, account, directory).getTokenCache().getAllAccounts();
        process.stdout.write(JSON.stringify(accounts));
    `], {
        input: JSON.stringify({
            config: {...config, cacheEncryptionKey: config.cacheEncryptionKey.toString('base64')},
            account: alice,
            directory,
        }),
        encoding: 'utf8',
        timeout: 5000,
    });
    assert.equal(JSON.parse(restoredAccounts)[0].homeAccountId, alice.homeAccountId);

    await save(alice);
    assert.notDeepEqual(await readFile(cachePath), encrypted);
    assert.deepEqual(await readdir(directory), [filename]);
});

test('accounts, environments, and clients use separate authenticated cache files', async (t) => {
    const {config, directory, save} = await fixture(t);
    await save(alice);
    const [aliceFilename] = await readdir(directory);
    await save(bob);
    const bobFilename = (await readdir(directory)).find((filename) => filename !== aliceFilename)!;

    const aliceClient = createAuthClient(config, alice, directory);
    const bobClient = createAuthClient(config, bob, directory);
    assert.equal((await aliceClient.getTokenCache().getAllAccounts())[0]!.homeAccountId, alice.homeAccountId);
    assert.equal((await bobClient.getTokenCache().getAllAccounts())[0]!.homeAccountId, bob.homeAccountId);
    const otherEnvironment = createAuthClient(config, {...alice, environment: 'other.example'}, directory);
    assert.deepEqual(await otherEnvironment.getTokenCache().getAllAccounts(), []);
    const otherClient = createAuthClient({...config, clientId: 'other-client'}, alice, directory);
    assert.deepEqual(await otherClient.getTokenCache().getAllAccounts(), []);

    await copyFile(path.join(directory, aliceFilename!), path.join(directory, bobFilename));
    await assert.rejects(bobClient.getTokenCache().getAllAccounts(), /Unable to decrypt or validate/);
});

test('wrong keys, tampering, and truncated files fail and release the account lock', {timeout: 5000}, async (t) => {
    const {config, directory, save} = await fixture(t);
    await save(alice);
    const [filename] = await readdir(directory);
    const cachePath = path.join(directory, filename!);
    const original = await readFile(cachePath);
    const wrongKeyClient = createAuthClient({...config, cacheEncryptionKey: randomBytes(32)}, alice, directory);
    await assert.rejects(wrongKeyClient.getTokenCache().getAllAccounts(), /Unable to decrypt or validate/);

    const client = createAuthClient(config, alice, directory);
    const tampered = Buffer.from(original);
    tampered[tampered.length - 1]! ^= 1;
    for (const invalid of [tampered, original.subarray(0, 20), Buffer.from('invalid format')]) {
        await writeFile(cachePath, invalid);
        await assert.rejects(client.getTokenCache().getAllAccounts(), /Unable to decrypt or validate/);
        await writeFile(cachePath, original);
        assert.equal((await client.getTokenCache().getAllAccounts())[0]!.homeAccountId, alice.homeAccountId);
    }
    assert.deepEqual(await readFile(cachePath), original);
});

test('missing caches are empty and filesystem read errors remain visible', {timeout: 5000}, async (t) => {
    const {config, directory, save} = await fixture(t);
    const client = createAuthClient(config, alice, directory);
    assert.deepEqual(await client.getTokenCache().getAllAccounts(), []);
    assert.deepEqual(await readdir(directory), []);
    await save(alice);
    const [filename] = await readdir(directory);
    const cachePath = path.join(directory, filename!);
    assert.equal((await client.getTokenCache().getAllAccounts()).length, 1);
    await rm(cachePath);
    assert.deepEqual(await client.getTokenCache().getAllAccounts(), []);
    await mkdir(cachePath);
    await assert.rejects(client.getTokenCache().getAllAccounts(), /Unable to read token cache/);
    await rm(cachePath, {recursive: true});
    assert.deepEqual(await client.getTokenCache().getAllAccounts(), []);
});

test('concurrent first-login imports merge the scopes already saved for the account', async (t) => {
    const {config, directory, save} = await fixture(t);
    const scopes = Array.from({length: 10}, (_, index) => `Scope.${index}`);
    await Promise.all(scopes.map((scope) => save(alice, scope)));
    const cache = createAuthClient(config, alice, directory).getTokenCache();
    assert.equal((await cache.getAllAccounts()).length, 1);
    const tokens = Object.values(JSON.parse(cache.serialize()).AccessToken) as {target: string}[];
    assert.deepEqual(tokens.map((token) => token.target).sort(), scopes.sort());
    assert.equal((await readdir(directory)).length, 1);
});

test('MSAL hooks serialize read-modify-write operations across client instances', {timeout: 5000}, async (t) => {
    const {config, directory, save} = await fixture(t);
    await save(alice);
    const scopes = Array.from({length: 10}, (_, index) => `Scope.${index}`);
    await Promise.all(scopes.map(async (scope) => {
        const cache = createAuthClient(config, alice, directory).getTokenCache();
        const context = new TokenCacheContext(cache, true);
        await cache.persistence.beforeCacheAccess(context);
        try {
            await setImmediate();
            const snapshot = JSON.parse(cache.serialize());
            const additionalTokens = JSON.parse(serializedCache(alice, scope)).AccessToken;
            snapshot.AccessToken = {...snapshot.AccessToken, ...additionalTokens};
            cache.deserialize(JSON.stringify(snapshot));
        } finally {
            await cache.persistence.afterCacheAccess(context);
        }
    }));
    const cache = createAuthClient(config, alice, directory).getTokenCache();
    await cache.getAllAccounts();
    assert.equal(Object.keys(JSON.parse(cache.serialize()).AccessToken).length, scopes.length + 1);
});

test('read-only access preserves the file and MSAL account removal is persisted', async (t) => {
    const {config, directory, save} = await fixture(t);
    await save(alice);
    const [filename] = await readdir(directory);
    const cachePath = path.join(directory, filename!);
    const original = await readFile(cachePath);
    const cache = createAuthClient(config, alice, directory).getTokenCache();
    const [account] = await cache.getAllAccounts();
    assert.deepEqual(await readFile(cachePath), original);
    await cache.removeAccount(account!);
    const restored = createAuthClient(config, alice, directory).getTokenCache();
    assert.deepEqual(await restored.getAllAccounts(), []);
    assert.deepEqual(JSON.parse(restored.serialize()).AccessToken, {});
});

test('foreign account writes fail without replacing the saved cache', {timeout: 5000}, async (t) => {
    const {config, directory, save} = await fixture(t);
    await save(alice);
    const [filename] = await readdir(directory);
    const cachePath = path.join(directory, filename!);
    const original = await readFile(cachePath);
    const foreignClient = createAuthClient(config);
    foreignClient.getTokenCache().deserialize(serializedCache(bob));
    await assert.rejects(persistAuthClientCache(config, alice, foreignClient, directory), /different account or client/);

    const cache = createAuthClient(config, alice, directory).getTokenCache();
    const context = new TokenCacheContext(cache, true);
    await cache.persistence.beforeCacheAccess(context);
    cache.deserialize(serializedCache(bob));
    await assert.rejects(cache.persistence.afterCacheAccess(context), /different account or client/);
    assert.deepEqual(await readFile(cachePath), original);
    assert.equal((await cache.getAllAccounts())[0]!.homeAccountId, alice.homeAccountId);
});

test('failed atomic replacement cleans temporary files and releases the account lock', {timeout: 5000}, async (t) => {
    const {config, directory, save} = await fixture(t);
    await save(alice);
    const [filename] = await readdir(directory);
    const cachePath = path.join(directory, filename!);
    const backupPath = `${cachePath}.backup`;
    const original = await readFile(cachePath);
    const cache = createAuthClient(config, alice, directory).getTokenCache();
    const context = new TokenCacheContext(cache, true);
    await cache.persistence.beforeCacheAccess(context);
    await rename(cachePath, backupPath);
    await mkdir(cachePath);
    await assert.rejects(cache.persistence.afterCacheAccess(context), /Unable to persist token cache/);
    assert.deepEqual(await readFile(backupPath), original);
    assert.equal((await readdir(directory)).some((entry) => entry.endsWith('.tmp')), false);
    await rm(cachePath, {recursive: true});
    await rename(backupPath, cachePath);
    assert.equal((await cache.getAllAccounts())[0]!.homeAccountId, alice.homeAccountId);
});
