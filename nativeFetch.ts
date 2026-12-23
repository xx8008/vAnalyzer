/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { createHash } from "crypto";

export const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_CACHEABLE_FILE_BYTES = 15 * 1024 * 1024;
const MAX_CACHED_FILES = 16;
const FILE_CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_CACHED_HASHES = 500;
const HASH_CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_REDIRECTS = 3;

const ALLOWED_DISCORD_CDN_HOSTS = new Set([
    "cdn.discordapp.com",
    "media.discordapp.net",
    "cdn.discord.com",
    "media.discord.net"
]);

export interface FetchedFile {
    buffer: Buffer;
    sha256: string;
    contentType: string;
    size: number;
}

interface CachedFileEntry {
    file: FetchedFile;
    expiresAt: number;
}

interface CachedHashEntry {
    sha256: string;
    size: number;
    contentType: string;
    expiresAt: number;
}

const fileCache = new Map<string, CachedFileEntry>();
const hashCache = new Map<string, CachedHashEntry>();
const inFlightFiles = new Map<string, Promise<FetchedFile>>();

export function isAllowedDiscordCdnUrl(rawUrl: string): boolean {
    try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol !== "https:") return false;
        if (parsed.username || parsed.password) return false;
        return ALLOWED_DISCORD_CDN_HOSTS.has(parsed.hostname.toLowerCase());
    } catch {
        return false;
    }
}

export async function fetchWithTimeout(
    url: string,
    init: RequestInit = {},
    timeoutMs: number = DEFAULT_FETCH_TIMEOUT_MS
): Promise<Response> {
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = init.signal
        ? AbortSignal.any([init.signal, timeoutSignal])
        : timeoutSignal;

    return fetch(url, { ...init, signal });
}

function pruneCache<V extends { expiresAt: number; }>(map: Map<string, V>, maxSize: number, now: number) {
    for (const [key, entry] of map.entries()) {
        if (entry.expiresAt <= now) map.delete(key);
    }
    while (map.size > maxSize) {
        const oldestKey = map.keys().next().value;
        if (!oldestKey) break;
        map.delete(oldestKey);
    }
}

export function getCachedFileHash(fileUrl: string): string | null {
    const entry = hashCache.get(fileUrl);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
        hashCache.delete(fileUrl);
        return null;
    }
    return entry.sha256;
}

export async function readResponseWithLimit(res: Response, maxBytes: number): Promise<Buffer> {
    const contentLength = Number(res.headers.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
        throw new Error(`File exceeds max size limit (${Math.round(maxBytes / (1024 * 1024))} MB)`);
    }

    // Stream chunk-by-chunk so chunked responses without Content-Length cannot OOM RAM.
    if (!res.body) {
        const buffer = Buffer.from(await res.arrayBuffer());
        if (buffer.byteLength > maxBytes) {
            throw new Error(`File exceeds max size limit (${Math.round(maxBytes / (1024 * 1024))} MB)`);
        }
        return buffer;
    }

    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;

            total += value.byteLength;
            if (total > maxBytes) {
                await reader.cancel().catch(() => { });
                throw new Error(`File exceeds max size limit (${Math.round(maxBytes / (1024 * 1024))} MB)`);
            }
            chunks.push(value);
        }
    } finally {
        reader.releaseLock();
    }

    return Buffer.concat(chunks, total);
}

async function fetchAllowedDiscordCdn(fileUrl: string, timeoutMs: number): Promise<Response> {
    let currentUrl = fileUrl;

    for (let i = 0; i <= MAX_REDIRECTS; i++) {
        if (!isAllowedDiscordCdnUrl(currentUrl)) {
            throw new Error("Blocked non-Discord CDN file URL");
        }

        const res = await fetchWithTimeout(currentUrl, { redirect: "manual" }, timeoutMs);
        if (res.status >= 300 && res.status < 400) {
            const location = res.headers.get("location");
            if (!location) throw new Error(`Redirect missing Location header (HTTP ${res.status})`);
            currentUrl = new URL(location, currentUrl).toString();
            continue;
        }

        return res;
    }

    throw new Error("Too many redirects while fetching file");
}

export async function fetchFileBuffer(
    fileUrl: string,
    maxBytes: number = DEFAULT_MAX_FILE_BYTES,
    timeoutMs: number = 30_000
): Promise<FetchedFile> {
    if (!isAllowedDiscordCdnUrl(fileUrl)) {
        throw new Error("Blocked non-Discord CDN file URL");
    }

    const now = Date.now();
    const cached = fileCache.get(fileUrl);
    if (cached && cached.expiresAt > now) {
        if (cached.file.size > maxBytes) {
            throw new Error(`File exceeds max size limit (${Math.round(maxBytes / (1024 * 1024))} MB)`);
        }
        return cached.file;
    }
    if (cached) fileCache.delete(fileUrl);

    const existing = inFlightFiles.get(fileUrl);
    if (existing) return existing;

    const promise = (async (): Promise<FetchedFile> => {
        const res = await fetchAllowedDiscordCdn(fileUrl, timeoutMs);
        if (!res.ok) {
            throw new Error(`Failed to fetch file: HTTP ${res.status}`);
        }

        const buffer = await readResponseWithLimit(res, maxBytes);
        const sha256 = createHash("sha256").update(buffer).digest("hex");
        const contentType = res.headers.get("content-type") || "application/octet-stream";
        const file: FetchedFile = { buffer, sha256, contentType, size: buffer.byteLength };

        const ts = Date.now();
        pruneCache(hashCache, MAX_CACHED_HASHES, ts);
        hashCache.set(fileUrl, { sha256, size: file.size, contentType, expiresAt: ts + HASH_CACHE_TTL_MS });

        if (file.size <= MAX_CACHEABLE_FILE_BYTES) {
            pruneCache(fileCache, MAX_CACHED_FILES, ts);
            fileCache.set(fileUrl, { file, expiresAt: ts + FILE_CACHE_TTL_MS });
        }

        return file;
    })().finally(() => {
        inFlightFiles.delete(fileUrl);
    });

    inFlightFiles.set(fileUrl, promise);
    return promise;
}
