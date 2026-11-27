import {loadClientConfig} from './config/clientConfig.ts';
import type {ClientConfig} from './config/clientConfig.ts';
import {loadSessionSecret} from './config/sessionSecret.ts';
import {loadCacheEncryptionKey} from './config/cacheEncryptionKey.ts';
import {loadRedirectUri} from './config/redirectUri.ts';

export type AuthConfig = ClientConfig & {
    redirectUri: string;
    sessionSecret: string;
    cacheEncryptionKey: Buffer;
};

export function loadAuthConfig(env: NodeJS.ProcessEnv = process.env): AuthConfig {
    const clientConfig = loadClientConfig(env);
    const sessionSecret = loadSessionSecret(env);
    const cacheEncryptionKey = loadCacheEncryptionKey(env);
    const redirectUri = loadRedirectUri(env);

    return {
        ...clientConfig,
        redirectUri,
        sessionSecret,
        cacheEncryptionKey,
    };
}
