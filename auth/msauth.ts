import {ConfidentialClientApplication} from '@azure/msal-node';
import type {AuthConfig} from './msauthConfig.ts';
import {EncryptedTokenCache} from './cache/encryptedTokenCache.ts';
import type {AccountCacheIdentity} from './cache/encryptedTokenCache.ts';

export function createAuthClient(
    config: AuthConfig,
    account?: AccountCacheIdentity,
    cacheDirectory?: string,
): ConfidentialClientApplication {
    // During sign-in, Microsoft has yet to identify the account. Start with an
    // in-memory cache and attach the encrypted cache on later requests.
    const cachePlugin = account
        ? new EncryptedTokenCache(config, account, () => client.clearCache(), cacheDirectory)
        : undefined;
    const client: ConfidentialClientApplication = new ConfidentialClientApplication({
        auth: {
            clientId: config.clientId,
            clientSecret: config.clientSecret,
            authority: config.authority,
        },
        cache: {
            cachePlugin,
        },
    });
    return client;
}

export async function persistAuthClientCache(
    config: AuthConfig,
    account: AccountCacheIdentity,
    client: ConfidentialClientApplication,
    cacheDirectory?: string,
): Promise<void> {
    const persistence = new EncryptedTokenCache(config, account, () => client.clearCache(), cacheDirectory);
    await persistence.importCache(client.getTokenCache().serialize());
}
