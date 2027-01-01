import {chmodSync, mkdirSync} from 'node:fs';
import path from 'node:path';
import {promisify} from 'node:util';
import type {Request, RequestHandler} from 'express';
import session from 'express-session';
import fileStore from 'session-file-store';
import type {AccountCacheIdentity} from './cache/encryptedTokenCache.ts';
import type {LoginParameters} from './interactiveLogin.ts';

const sessionLifetime = 30 * 24 * 60 * 60 * 1000;
const loginLifetime = 10 * 60 * 1000;
const sessionDirectory = path.join(import.meta.dirname, '..', '.mailbridge', 'sessions');
const FileStore = fileStore(session);
const loginsBeingConsumed = new Set<string>();

declare module 'express-session' {
    interface SessionData {
        pendingLogin?: LoginParameters & {expiresAt: number};
        account?: AccountCacheIdentity;
    }
}

function decodeSession(contents: string): session.SessionData | null {
    const data = JSON.parse(contents);
    // The file store normally expires sessions relative to the last write.
    if (!(Date.parse(data.cookie.expires) > Date.now())) {
        return null;
    }
    if (data.pendingLogin?.expiresAt <= Date.now()) {
        delete data.pendingLogin;
    }
    return data;
}

export function createSessionMiddleware(secret: string, directory = sessionDirectory): RequestHandler {
    mkdirSync(directory, {recursive: true, mode: 0o700});
    chmodSync(directory, 0o700);
    const store = new FileStore({
        path: directory,
        ttl: sessionLifetime / 1000,
        retries: 0,
        decoder: decodeSession,
    });
    // FileStore adds __lastAccess. Keep it off the live session so Express
    // doesn't see an extra modification and repeat an explicit save.
    const writeSession = store.set.bind(store);
    store.set = (id, data, callback) => writeSession(id, {...data}, callback);
    // Express normally resets the cookie expiry at the end of each request.
    const restoreSession = store.createSession.bind(store);
    store.createSession = (req, data) => {
        const restored = restoreSession(req, data);
        restored.touch = function () {
            return this;
        };
        return restored;
    };
    // Read-only requests should never rewrite a newer login or a retired session.
    store.touch = undefined;

    return session({
        name: 'mailbridge.sid',
        secret,
        store,
        resave: false,
        saveUninitialized: false,
        rolling: false,
        cookie: {secure: true, httpOnly: true, sameSite: 'lax', maxAge: sessionLifetime},
    });
}

export async function savePendingLogin(req: Request, login: LoginParameters): Promise<void> {
    // Each session tracks one attempt. Starting over invalidates the previous callback.
    req.session.pendingLogin = {...login, expiresAt: Date.now() + loginLifetime};
    await promisify(req.session.save).call(req.session);
}

export async function consumePendingLogin(req: Request, state: unknown): Promise<LoginParameters | undefined> {
    const pending = req.session.pendingLogin;
    if (!pending || !pending.nonce || pending.expiresAt <= Date.now() || pending.state !== state) {
        return undefined;
    }

    // Two requests can load the same session before either callback saves it.
    // Claim the state in this process and recheck the saved copy for stale reads.
    if (loginsBeingConsumed.has(pending.state)) {
        return undefined;
    }
    loginsBeingConsumed.add(pending.state);
    try {
        const stored = await promisify(req.sessionStore.get).call(req.sessionStore, req.sessionID);
        if (stored?.pendingLogin?.state !== pending.state) {
            return undefined;
        }
        delete req.session.pendingLogin;
        await promisify(req.session.save).call(req.session);
        return pending;
    } finally {
        loginsBeingConsumed.delete(pending.state);
    }
}

export async function saveAuthenticatedAccount(req: Request, account: AccountCacheIdentity): Promise<void> {
    // Rotate the session ID after sign-in. Only the cache lookup fields belong
    // in the session file, which is stored separately from the encrypted tokens.
    await promisify(req.session.regenerate).call(req.session);
    req.session.account = {homeAccountId: account.homeAccountId, environment: account.environment};
    await promisify(req.session.save).call(req.session);
}
