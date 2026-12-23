/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { extractDomain } from "./utils";

export { extractDomain };

export type ThreatLevel = "malicious" | "suspicious";

export interface ThreatEntry {
    level: ThreatLevel;
    reasons: string[];
    timestamp: number;
}
class LRUThreatStore {
    private store = new Map<string, ThreatEntry>();
    private readonly maxSize = 10000;

    get(key: string): ThreatEntry | undefined {
        if (!this.store.has(key)) return undefined;
        // move to end (most recently used)
        const value = this.store.get(key)!;
        this.store.delete(key);
        this.store.set(key, value);
        return value;
    }

    set(key: string, value: ThreatEntry): void {
        if (this.store.has(key)) {
            this.store.delete(key);
        }
        this.store.set(key, value);

        if (this.store.size > this.maxSize) {
            const oldestKey = this.store.keys().next().value;
            if (oldestKey) {
                this.store.delete(oldestKey);
            }
        }
    }

    has(key: string): boolean {
        return this.store.has(key);
    }

    clear(): void {
        this.store.clear();
    }

    size(): number {
        return this.store.size;
    }
}

const flaggedDomains = new LRUThreatStore();
const flaggedUrls = new LRUThreatStore();

const SHARED_FILE_HOSTS = new Set([
    "cdn.discordapp.com",
    "media.discordapp.net",
    "cdn.discord.com",
    "media.discord.net",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "gist.githubusercontent.com",
    "github.com",
    "dropbox.com",
    "dl.dropboxusercontent.com",
    "drive.google.com",
    "mega.nz",
    "catbox.moe",
    "files.catbox.moe",
    "gofile.io",
    "mediafire.com",
    "cdn.jsdelivr.net"
]);

export function isSharedFileHost(urlOrDomain: string): boolean {
    const domain = extractDomain(urlOrDomain).toLowerCase();
    return SHARED_FILE_HOSTS.has(domain);
}

function normalizeUrlKey(url: string): string {
    try {
        const parsed = new URL(url);
        const host = parsed.hostname.toLowerCase();
        // Strip expiring query signatures on Discord CDN URLs so warnings match the same file.
        if (host === "cdn.discordapp.com" || host === "media.discordapp.net" || host === "cdn.discord.com" || host === "media.discord.net") {
            return `${parsed.protocol}//${host}${parsed.pathname}`.toLowerCase();
        }
        return `${parsed.protocol}//${host}${parsed.pathname}${parsed.search}`.toLowerCase();
    } catch {
        return url.trim().toLowerCase();
    }
}

function upsertThreat(store: LRUThreatStore, key: string, level: ThreatLevel, reason: string) {
    const existing = store.get(key);

    if (existing) {
        if (level === "malicious") existing.level = "malicious";
        if (!existing.reasons.includes(reason)) existing.reasons.push(reason);
        existing.timestamp = Date.now();
        store.set(key, existing);
    } else {
        store.set(key, {
            level,
            reasons: [reason],
            timestamp: Date.now()
        });
    }
}

export function flagDomain(domain: string, level: ThreatLevel, reason: string) {
    upsertThreat(flaggedDomains, domain.toLowerCase(), level, reason);
}

export function flagUrl(url: string, level: ThreatLevel, reason: string) {
    upsertThreat(flaggedUrls, normalizeUrlKey(url), level, reason);
}

export function getThreat(url: string): ThreatEntry | null {
    // 1. Check exact file/URL match first
    const exactUrl = flaggedUrls.get(normalizeUrlKey(url));
    if (exactUrl) return exactUrl;

    const domain = extractDomain(url);

    // 2. Exact domain match
    const exact = flaggedDomains.get(domain);
    if (exact) return exact;

    // 3. Check parent domains
    const parts = domain.split(".");
    for (let i = 1; i < parts.length - 1; i++) {
        const parent = parts.slice(i).join(".");
        const entry = flaggedDomains.get(parent);
        if (entry) return entry;
    }

    return null;
}

export function clearThreats() {
    flaggedDomains.clear();
    flaggedUrls.clear();
}
