import {requiredEnvironmentValue} from './environment.ts';

export function loadSessionSecret(env: NodeJS.ProcessEnv): string {
    const sessionSecret = requiredEnvironmentValue(env, 'SESSION_SECRET');
    if (Buffer.byteLength(sessionSecret, 'utf8') < 32) {
        throw new Error('SESSION_SECRET must contain at least 32 bytes');
    }
    return sessionSecret;
}
