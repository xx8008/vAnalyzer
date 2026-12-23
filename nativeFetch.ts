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

export async function fetchFileBuffer(
    fileUrl: string,
    maxBytes: number = DEFAULT_MAX_FILE_BYTES,
    timeoutMs: number = 30_000
): Promise<FetchedFile> {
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
        const res = await fetchWithTimeout(fileUrl, {}, timeoutMs);
        if (!res.ok) {
            throw new Error(`Failed to fetch file: HTTP ${res.status}`);
        }

        const contentLength = Number(res.headers.get("content-length"));
        if (Number.isFinite(contentLength) && contentLength > maxBytes) {
            throw new Error(`File exceeds max size limit (${Math.round(maxBytes / (1024 * 1024))} MB)`);
        }

        const buffer = Buffer.from(await res.arrayBuffer());
        if (buffer.byteLength > maxBytes) {
            throw new Error(`File exceeds max size limit (${Math.round(maxBytes / (1024 * 1024))} MB)`);
        }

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
