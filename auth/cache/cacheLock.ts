const pendingAccesses = new Map<string, Promise<void>>();

// All instances in this process share a queue for each resolved cache-file path.
export async function acquireCacheLock(cachePath: string): Promise<() => void> {
    const previousAccess = pendingAccesses.get(cachePath) ?? Promise.resolve();
    let releaseAccess!: () => void;
    const currentAccess = new Promise<void>((resolve) => {
        releaseAccess = resolve;
    });
    // Join the queue before waiting so a later caller also waits for our release.
    const queuedAccess = previousAccess.then(() => currentAccess);
    pendingAccesses.set(cachePath, queuedAccess);
    await previousAccess;

    return () => {
        releaseAccess();
        // A newer caller may already have replaced our entry.
        if (pendingAccesses.get(cachePath) === queuedAccess) {
            pendingAccesses.delete(cachePath);
        }
    };
}
