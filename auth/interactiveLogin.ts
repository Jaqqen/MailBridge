import {ConfidentialClientApplication, CryptoProvider, ResponseMode} from '@azure/msal-node';
import {createAuthClient, persistAuthClientCache} from './msauth.ts';
import type {AuthConfig} from './msauthConfig.ts';
import type {AccountCacheIdentity} from './cache/encryptedTokenCache.ts';

export type LoginParameters = {
    state: string;
    nonce: string;
    codeVerifier: string;
};

export async function createLoginRequest(config: AuthConfig, loginHint: string) {
    const crypto = new CryptoProvider();
    const {verifier, challenge} = await crypto.generatePkceCodes();
    const state = crypto.createNewGuid();
    const nonce = crypto.createNewGuid();
    // Only the PKCE challenge travels in the browser URL. The session keeps
    // the verifier for the server-to-server code exchange.
    const url = await createAuthClient(config).getAuthCodeUrl({
        scopes: config.scopes,
        redirectUri: config.redirectUri,
        responseMode: ResponseMode.QUERY,
        loginHint,
        state,
        nonce,
        codeChallenge: challenge,
        codeChallengeMethod: 'S256',
    });
    return {url, parameters: {state, nonce, codeVerifier: verifier}};
}

export async function exchangeLoginCode(
    config: AuthConfig,
    code: string,
    login: LoginParameters,
    cacheDirectory?: string,
): Promise<AccountCacheIdentity> {
    // consumePendingLogin has already validated state. MSAL still needs the
    // verifier to redeem the code and the nonce to check the returned ID token.
    const client: ConfidentialClientApplication = createAuthClient(config);

    // MSAL returns the full AuthenticationResult and caches its tokens in memory.
    // We extract only account to select the encrypted cache and link it to the session.
    const {account} = await client.acquireTokenByCode({
        scopes: config.scopes,
        redirectUri: config.redirectUri,
        code,
        codeVerifier: login.codeVerifier,
        nonce: login.nonce,
    });
    if (!account) {
        throw new Error('Microsoft did not return an account');
    }
    const identity = {homeAccountId: account.homeAccountId, environment: account.environment};
    await persistAuthClientCache(config, identity, client, cacheDirectory);
    // TODO: When listing Microsoft Graph mail folders, use this identity to
    // reload the cached account and call acquireTokenSilent for an access token.
    return identity;
}
