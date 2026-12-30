const pendingAccesses = new Map<string, Promise<void>>();

// All instances in this process share a queue for each resolved cache-file path.
export async function acquireCacheLock(cachePath: string): Promise<() => void> {
    const previousAccess = pendingAccesses.get(cachePath) ?? Promise.resolve();
    let releaseAccess!: () => void;
    const currentAccess = new Promise<void>((resolve) => {
        releaseAccess = resolve;
    });
    const queuedAccess = previousAccess.then(() => currentAccess);
    pendingAccesses.set(cachePath, queuedAccess);
    await previousAccess;

    return () => {
        releaseAccess();
        if (pendingAccesses.get(cachePath) === queuedAccess) {
            pendingAccesses.delete(cachePath);
        }
    };
}
