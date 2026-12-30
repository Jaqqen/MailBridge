import { Buffer } from 'node:buffer';
import {createCipheriv, createDecipheriv, randomBytes} from 'node:crypto';

const formatVersion = Buffer.from('MBC1');
const initializationVectorLength = 12;
const authenticationTagLength = 16;
const headerLength = formatVersion.length + initializationVectorLength + authenticationTagLength;

export function encryptCache(serializedCache: string, key: Buffer, cacheIdentity: string): Buffer {
    const initializationVector = randomBytes(initializationVectorLength);
    const cipher = createCipheriv('aes-256-gcm', key, initializationVector, {
        authTagLength: authenticationTagLength,
    });
    cipher.setAAD(Buffer.from(cacheIdentity));
    const ciphertext = Buffer.concat([cipher.update(serializedCache, 'utf8'), cipher.final()]);

    return Buffer.concat([formatVersion, initializationVector, cipher.getAuthTag(), ciphertext]);
}

export function decryptCache(encryptedCache: Buffer, key: Buffer, cacheIdentity: string): string {
    if (encryptedCache.length < headerLength || !encryptedCache.subarray(0, formatVersion.length).equals(formatVersion)) {
        throw new Error('Invalid encrypted token cache format');
    }

    const initializationVectorEnd = formatVersion.length + initializationVectorLength;
    const initializationVector = encryptedCache.subarray(formatVersion.length, initializationVectorEnd);
    const authenticationTag = encryptedCache.subarray(initializationVectorEnd, headerLength);
    const ciphertext = encryptedCache.subarray(headerLength);
    const decipher = createDecipheriv('aes-256-gcm', key, initializationVector, {
        authTagLength: authenticationTagLength,
    });
    decipher.setAAD(Buffer.from(cacheIdentity));
    decipher.setAuthTag(authenticationTag);

    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}
