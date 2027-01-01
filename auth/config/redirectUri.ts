import {Path} from '../../routes/msauth/msauthRouterPaths.ts';

export function loadRedirectUri(env: NodeJS.ProcessEnv): string {
    // Local validation only checks URL syntax and HTTPS. Entra checks registration
    // and can reject a mismatch before the browser ever reaches our callback.
    const redirectUri = env.MS_REDIRECT_URI?.trim() ?? `https://localhost:8443${Path.fullCallback}`;
    let callbackUrl: URL;
    try {
        callbackUrl = new URL(redirectUri);
    } catch {
        throw new Error('MS_REDIRECT_URI must be an absolute HTTPS URL');
    }
    if (
        callbackUrl.protocol !== 'https:' ||
        callbackUrl.username ||
        callbackUrl.password ||
        callbackUrl.hash
    ) {
        throw new Error('MS_REDIRECT_URI must be an absolute HTTPS URL without credentials or a fragment');
    }
    return redirectUri;
}
