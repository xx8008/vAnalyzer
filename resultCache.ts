/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

interface CacheEntry<T> {
    value: T;
    expiresAt: number;
}

const MAX_CACHE_ENTRIES = 500;
const cache = new Map<string, CacheEntry<unknown>>();

function prune(now: number) {
    for (const [key, entry] of cache.entries()) {
        if (entry.expiresAt <= now) cache.delete(key);
    }
    while (cache.size > MAX_CACHE_ENTRIES) {
        const oldestKey = cache.keys().next().value;
        if (!oldestKey) break;
        cache.delete(oldestKey);
    }
}

export function getCachedResult<T>(key: string): T | null {
    const entry = cache.get(key);
    if (!entry) return null;

    if (entry.expiresAt <= Date.now()) {
        cache.delete(key);
        return null;
    }

    // Refresh LRU order
    cache.delete(key);
    cache.set(key, entry);
    return entry.value as T;
}

export function setCachedResult<T>(key: string, value: T, ttlMs: number): void {
    const now = Date.now();
    if (cache.has(key)) cache.delete(key);
    cache.set(key, { value, expiresAt: now + ttlMs });
    if (cache.size > MAX_CACHE_ENTRIES) {
        prune(now);
    }
}

export function clearResultCache(): void {
    cache.clear();
}
