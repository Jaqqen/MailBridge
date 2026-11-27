import {requiredEnvironmentValue} from './environment.ts';

// A 32-byte key uses 43 Base64 characters, with an optional trailing '='.
const base64Encoded32ByteKeyPattern = /^[A-Za-z0-9+/]{43}=?$/;

function removeBase64Padding(value: string): string {
    return value.replace(/=$/, '');
}

const validateEncryptionKey = (encodedKey: string, cacheEncryptionKey: Buffer): void => {
    const hasValidKeyFormat = base64Encoded32ByteKeyPattern.test(encodedKey);
    const hasValidKeyLength = cacheEncryptionKey.length === 32;
    const reencodedBase64Key = removeBase64Padding(cacheEncryptionKey.toString('base64'));
    const providedBase64Key = removeBase64Padding(encodedKey);
    const hasCanonicalEncoding = reencodedBase64Key === providedBase64Key;

    if (!hasValidKeyFormat || !hasValidKeyLength || !hasCanonicalEncoding) {
        throw new Error('MS_CACHE_ENCRYPTION_KEY must be a base64-encoded 32-byte key');
    }
}

export function loadCacheEncryptionKey(env: NodeJS.ProcessEnv): Buffer {
    const encodedKey = requiredEnvironmentValue(env, 'MS_CACHE_ENCRYPTION_KEY');
    const cacheEncryptionKey = Buffer.from(encodedKey, 'base64');

    validateEncryptionKey(encodedKey, cacheEncryptionKey);
    return cacheEncryptionKey;
}
