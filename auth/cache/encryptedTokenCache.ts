import {createHash, randomUUID} from 'node:crypto';
import {chmod, mkdir, open, readFile, rename, rm} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import type {AccountInfo, ICachePlugin, TokenCacheContext} from '@azure/msal-node';
import type {AuthConfig} from '../msauthConfig.ts';
import {encryptCache, decryptCache} from './cacheEncryption.ts';
import {acquireCacheLock} from './cacheLock.ts';

export type AccountCacheIdentity = Pick<AccountInfo, 'homeAccountId' | 'environment'>;
type SerializedCache = Record<string, Record<string, Record<string, unknown>>>;

const defaultCacheDirectory = fileURLToPath(new URL('../../.mailbridge/token-cache/', import.meta.url));

function isRecord(value: unknown): value is Record<string, unknown> {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export class EncryptedTokenCache implements ICachePlugin {
    private readonly directory: string;
    private readonly cachePath: string;
    private readonly cacheIdentity: string;
    private readonly encryptionKey: Buffer;
    private readonly account: AccountCacheIdentity;
    private readonly clientId: string;
    private readonly clearInMemoryCache: () => void;
    private readonly activeAccesses = new WeakMap<TokenCacheContext, () => void>();

    constructor(
        config: Pick<AuthConfig, 'clientId' | 'cacheEncryptionKey'>,
        account: AccountCacheIdentity,
        clearInMemoryCache: () => void,
        directory: string = defaultCacheDirectory,
    ) {
        if (!account.homeAccountId.trim() || !account.environment.trim()) {
            throw new Error('Token cache requires an authenticated account ID and environment');
        }
        if (config.cacheEncryptionKey.length !== 32) {
            throw new Error('Token cache encryption requires a 32-byte key');
        }
        this.clientId = config.clientId;
        this.clearInMemoryCache = clearInMemoryCache;
        this.account = {...account, environment: account.environment.toLowerCase()};
        this.encryptionKey = Buffer.from(config.cacheEncryptionKey);
        this.directory = path.resolve(directory);
        this.cacheIdentity = createHash('sha256')
            .update(JSON.stringify([this.clientId, this.account.environment, this.account.homeAccountId]))
            .digest('hex');
        this.cachePath = path.join(this.directory, `${this.cacheIdentity}.bin`);
    }

    async beforeCacheAccess(context: TokenCacheContext): Promise<void> {
        const release = await acquireCacheLock(this.cachePath);
        try {
            const serializedCache = await this.read();
            // MSAL's deserialize merges entries, so replace the previous snapshot first.
            this.clearInMemoryCache();
            context.tokenCache.deserialize(serializedCache ?? '{}');
            this.activeAccesses.set(context, release);
        } catch (error) {
            release();
            throw error;
        }
    }

    async afterCacheAccess(context: TokenCacheContext): Promise<void> {
        const release = this.activeAccesses.get(context);
        // MSAL can call this hook from a finally block after loading failed.
        if (!release) {
            return;
        }
        this.activeAccesses.delete(context);
        try {
            if (context.cacheHasChanged) {
                await this.write(context.tokenCache.serialize());
            }
        } finally {
            release();
        }
    }

    // The first code exchange discovers the account identity. Merge that new
    // client's cache into the account's existing cache without losing other scopes.
    async importCache(serializedCache: string): Promise<void> {
        const incomingCache = this.parseCache(serializedCache);
        const release = await acquireCacheLock(this.cachePath);
        try {
            const existingCache = this.parseCache(await this.read() ?? '{}');
            const mergedCache: SerializedCache = Object.create(null);
            // Visit each section name once, even if only one cache has it.
            // Incoming records replace existing records only when their keys match.
            for (const section of new Set([...Object.keys(existingCache), ...Object.keys(incomingCache)])) {
                mergedCache[section] = {...existingCache[section], ...incomingCache[section]};
            }
            await this.write(JSON.stringify(mergedCache));
        } finally {
            release();
        }
    }

    private parseCache(serializedCache: string): SerializedCache {
        const cache: unknown = JSON.parse(serializedCache);
        if (!isRecord(cache)) {
            throw new Error('Invalid serialized token cache');
        }
        for (const records of Object.values(cache)) {
            if (!isRecord(records)) {
                throw new Error('Invalid token cache section');
            }
            for (const record of Object.values(records)) {
                if (!isRecord(record)) {
                    throw new Error('Invalid token cache record');
                }
                const hasDifferentAccount = record.home_account_id !== undefined
                    && record.home_account_id !== this.account.homeAccountId;
                const hasDifferentEnvironment = record.environment !== undefined
                    && (typeof record.environment !== 'string'
                        || record.environment.toLowerCase() !== this.account.environment);
                const hasDifferentClient = record.client_id !== undefined
                    && record.client_id !== this.clientId;
                if (hasDifferentAccount || hasDifferentEnvironment || hasDifferentClient) {
                    throw new Error('Token cache contains data for a different account or client');
                }
            }
        }
        return cache as SerializedCache;
    }

    private async read(): Promise<string | undefined> {
        let encryptedCache: Buffer;
        try {
            encryptedCache = await readFile(this.cachePath);
        } catch (error) {
            if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
                return undefined;
            }
            throw new Error('Unable to read token cache', {cause: error});
        }
        try {
            const serializedCache = decryptCache(encryptedCache, this.encryptionKey, this.cacheIdentity);
            this.parseCache(serializedCache);
            return serializedCache;
        } catch (error) {
            throw new Error('Unable to decrypt or validate token cache', {cause: error});
        }
    }

    private async write(serializedCache: string): Promise<void> {
        this.parseCache(serializedCache);
        const encryptedCache = encryptCache(serializedCache, this.encryptionKey, this.cacheIdentity);
        const temporaryPath = `${this.cachePath}.${randomUUID()}.tmp`;
        try {
            await mkdir(this.directory, {recursive: true, mode: 0o700});
            await chmod(this.directory, 0o700);
            const temporaryFile = await open(temporaryPath, 'wx', 0o600);
            try {
                try {
                    await temporaryFile.writeFile(encryptedCache);
                    await temporaryFile.sync();
                } finally {
                    await temporaryFile.close();
                }
                await rename(temporaryPath, this.cachePath);
            } finally {
                await rm(temporaryPath, {force: true});
            }
        } catch (error) {
            throw new Error('Unable to persist token cache', {cause: error});
        }
    }
}
