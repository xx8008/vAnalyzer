/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchWithTimeout } from "../../nativeFetch";

// https://cord.cat/docs

const MAX_CACHE = 16;
const CACHE_TTL_MS = 10 * 60 * 1000;
const resultCache = new Map<string, { data: any; ts: number; }>();

function evictExpiredAndOldest(now: number) {
    for (const [k, v] of resultCache.entries()) {
        if (now - v.ts > CACHE_TTL_MS) resultCache.delete(k);
    }
    while (resultCache.size >= MAX_CACHE) {
        const oldestKey = resultCache.keys().next().value;
        if (!oldestKey) break;
        resultCache.delete(oldestKey);
    }
}

export async function queryCordCat(_: IpcMainInvokeEvent, userId: string, apiKey: string): Promise<{ status: number; data: any; }> {
    if (!/^\d{17,20}$/.test(userId)) {
        return { status: 400, data: "Invalid Discord user ID" };
    }

    const now = Date.now();
    const cached = resultCache.get(userId);
    if (cached && now - cached.ts <= CACHE_TTL_MS) {
        // move to end
        resultCache.delete(userId);
        resultCache.set(userId, cached);
        return { status: 200, data: cached.data };
    }
    if (cached) resultCache.delete(userId);

    try {
        const res = await fetchWithTimeout(`https://api.cord.cat/api/v2/query/${encodeURIComponent(userId)}`, {
            headers: {
                "accept": "application/json",
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "authorization": `Bearer ${apiKey}`,
            }
        }, 15_000);

        if (!res.ok) {
            return { status: res.status, data: await res.text() };
        }

        const data = await res.json();
        evictExpiredAndOldest(Date.now());
        resultCache.set(userId, { data, ts: Date.now() });
        return { status: 200, data };
    } catch (e) {
        return { status: -1, data: String(e) };
    }
}
