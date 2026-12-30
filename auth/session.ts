import {chmodSync, mkdirSync} from 'node:fs';
import path from 'node:path';
import {promisify} from 'node:util';
import type {Request, RequestHandler} from 'express';
import session from 'express-session';
import fileStore from 'session-file-store';
import type {AccountCacheIdentity} from './cache/encryptedTokenCache.ts';

const sessionLifetime = 30 * 24 * 60 * 60 * 1000;
const loginLifetime = 10 * 60 * 1000;
const sessionDirectory = path.join(import.meta.dirname, '..', '.mailbridge', 'sessions');
const FileStore = fileStore(session);

declare module 'express-session' {
    interface SessionData {
        loginHints?: string[];
        pendingLogin?: {state: string; codeVerifier: string; expiresAt: number};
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

export async function savePendingLogin(req: Request, state: string, codeVerifier: string): Promise<void> {
    req.session.pendingLogin = {state, codeVerifier, expiresAt: Date.now() + loginLifetime};
    await promisify(req.session.save).call(req.session);
}

export async function saveAuthenticatedAccount(req: Request, account: AccountCacheIdentity): Promise<void> {
    await promisify(req.session.regenerate).call(req.session);
    req.session.account = {homeAccountId: account.homeAccountId, environment: account.environment};
    await promisify(req.session.save).call(req.session);
}
