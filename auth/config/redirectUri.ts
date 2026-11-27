export function loadRedirectUri(env: NodeJS.ProcessEnv): string {
    const redirectUri = env.MS_REDIRECT_URI?.trim() ?? 'https://localhost:8443/msauth/callback';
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
