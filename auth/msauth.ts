import {ConfidentialClientApplication} from '@azure/msal-node';
import type {AuthConfig} from './msauthConfig.ts';

// Each caller gets a separate token cache, ready for per-user persistence.
export function createAuthClient(config: AuthConfig): ConfidentialClientApplication {
    return new ConfidentialClientApplication({
        auth: {
            clientId: config.clientId,
            clientSecret: config.clientSecret,
            authority: config.authority,
        },
    });
}
