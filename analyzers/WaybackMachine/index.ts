/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { PluginNative } from "@utils/types";

import { getCachedResult, setCachedResult } from "../../resultCache";
import { AnalysisValue, extractDomain, safeToast } from "../../utils";

const Native = VencordNative.pluginHelpers.vAnalyzer as PluginNative<typeof import("./native")>;
const WAYBACK_CACHE_TTL_MS = 30 * 60 * 1000;

function formatWaybackTimestamp(ts: string): string {
    // YYYYMMDDHHmmss
    if (ts.length < 8) return ts;
    return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}`;
}

export async function analyzeWithWayback(url: string, silent = false): Promise<AnalysisValue | null> {
    const domain = extractDomain(url);
    const cacheKey = `wayback:${url}`;
    const cached = getCachedResult<AnalysisValue>(cacheKey);
    if (cached) return cached;

    if (!silent) safeToast(`Checking Wayback Machine for ${domain}...`);

    const result = await Native.queryWayback(url);

    if (result.status !== 200 || !result.data) {
        if (!silent) safeToast(`Wayback lookup failed: ${result.error ?? "unknown error"}`, "critical");
        return null;
    }

    const details: AnalysisValue["details"] = [];
    const snapshot = result.data.archived_snapshots?.closest;

    if (!snapshot || !snapshot.available || typeof snapshot.timestamp !== "string") {
        details.push({
            message: `No snapshots found for ${domain}`,
            type: "suspicious"
        });
        details.push({
            message: "No archive history",
            type: "suspicious"
        });
        return { details, timestamp: Date.now() };
    }

    const snapshotDate = formatWaybackTimestamp(snapshot.timestamp);
    const snapshotYear = parseInt(snapshot.timestamp.slice(0, 4), 10);
    const yearsArchived = new Date().getFullYear() - snapshotYear;

    let archiveType: "safe" | "suspicious";
    if (yearsArchived >= 1) {
        archiveType = "safe";
    } else {
        archiveType = "suspicious";
    }
    details.push({
        message: `[Wayback] First seen: ${snapshotDate} (${yearsArchived}y ago)`,
        type: archiveType
    });

    details.push({
        message: `[Wayback] Snapshot: ${snapshot.url}`,
        type: "neutral"
    });

    const value: AnalysisValue = { details, timestamp: Date.now() };
    setCachedResult(cacheKey, value, WAYBACK_CACHE_TTL_MS);
    if (!silent) safeToast(`Wayback snapshot found for ${domain}`, "success");
    return value;
}
