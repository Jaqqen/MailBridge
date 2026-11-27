export function requiredEnvironmentValue(env: NodeJS.ProcessEnv, name: string): string {
    const value = env[name];
    if (!value?.trim()) {
        throw new Error(`Set the ${name} environment variable`);
    }
    return value;
}
