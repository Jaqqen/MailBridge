import {requiredEnvironmentValue} from './environment.ts';

export type ClientConfig = {
    clientId: string;
    clientSecret: string;
    authority: string;
    scopes: string[];
};

export function loadClientConfig(env: NodeJS.ProcessEnv): ClientConfig {
    return {
        clientId: requiredEnvironmentValue(env, 'MS_CLIENT_ID').trim(),
        clientSecret: requiredEnvironmentValue(env, 'MS_CLIENT_SECRET'),
        authority: 'https://login.microsoftonline.com/common',
        scopes: ['User.Read', 'Mail.Read', 'offline_access'],
    };
}
