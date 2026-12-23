/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchWithTimeout, readResponseWithLimit } from "../../nativeFetch";

let cachedDomains: Set<string> | null = null;
let lastFetch = 0;
let inFlightFetch: Promise<Set<string>> | null = null;
const CACHE_TTL = 30 * 60 * 1000;
const MAX_CERTPL_BYTES = 20 * 1024 * 1024;

async function fetchList(): Promise<Set<string>> {
    const now = Date.now();
    if (cachedDomains && (now - lastFetch) < CACHE_TTL) {
        return cachedDomains;
    }

    if (inFlightFetch) return inFlightFetch;

    inFlightFetch = (async () => {
        const res = await fetchWithTimeout("https://hole.cert.pl/domains/v2/domains.json", {
            headers: {
                "accept": "application/json",
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
            }
        }, 20_000);

        if (!res.ok) {
            throw new Error(`CERT.PL fetch failed: HTTP ${res.status}`);
        }

        const raw = await readResponseWithLimit(res, MAX_CERTPL_BYTES);
        const entries = JSON.parse(raw.toString("utf-8")) as Array<{ DomainAddress?: string; }>;
        const domainSet = new Set<string>();
        if (Array.isArray(entries)) {
            for (const entry of entries) {
                if (typeof entry?.DomainAddress === "string" && entry.DomainAddress) {
                    domainSet.add(entry.DomainAddress.toLowerCase());
                }
            }
        }

        cachedDomains = domainSet;
        lastFetch = Date.now();
        return domainSet;
    })().finally(() => {
        inFlightFetch = null;
    });

    return inFlightFetch;
}

export async function queryCertPL(_: IpcMainInvokeEvent, domain: string): Promise<{ found: boolean; error?: string; }> {
    try {
        const domainSet = await fetchList();
        const normalizedDomain = domain.toLowerCase();

        // exact domain
        let found = domainSet.has(normalizedDomain);

        // parent domains
        if (!found) {
            const parts = normalizedDomain.split(".");
            for (let i = 1; i < parts.length - 1; i++) {
                const parent = parts.slice(i).join(".");
                if (domainSet.has(parent)) {
                    found = true;
                    break;
                }
            }
        }

        return { found };
    } catch (e) {
        return { found: false, error: String(e) };
    }
}
