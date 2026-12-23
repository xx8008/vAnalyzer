/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { PluginNative } from "@utils/types";

import { getCachedResult, setCachedResult } from "../../resultCache";
import { settings } from "../../settings";
import { AnalysisValue, safeToast } from "../../utils";

const Native = VencordNative.pluginHelpers.vAnalyzer as PluginNative<typeof import("./native")>;
const VT_CACHE_TTL_MS = 15 * 60 * 1000;

function buildDetails(stats: any): AnalysisValue["details"] {
    const details: AnalysisValue["details"] = [];

    const malicious = Number(stats?.malicious) || 0;
    const suspicious = Number(stats?.suspicious) || 0;
    const harmless = Number(stats?.harmless) || 0;
    const undetected = Number(stats?.undetected) || 0;

    const total = malicious + suspicious + harmless + undetected;
    if (total === 0) {
        details.push({ message: "[VT] No analysis results available", type: "neutral" });
        return details;
    }

    let type: "malicious" | "suspicious" | "safe";
    if (malicious > 0) {
        type = "malicious";
    } else if (suspicious > 0) {
        type = "suspicious";
    } else {
        type = "safe";
    }
    details.push({
        message: `[VT] Engines: ${malicious} mal / ${suspicious} sus / ${harmless + undetected} safe`,
        type
    });

    return details;
}

async function waitForVirusTotalReport(apiKey: string, analysisId: string, silent: boolean): Promise<any | null> {
    for (let i = 0; i < 8; i++) {
        if (i > 0) {
            await new Promise(resolve => setTimeout(resolve, 2500));
        }

        const reportResult = await Native.getVirusTotalFileReport(apiKey, analysisId);
        if (reportResult.status === 200 && reportResult.data) {
            return reportResult.data;
        }

        if (!silent && i === 0) {
            safeToast("VirusTotal is still processing the file. Waiting for report...");
        }
    }

    return null;
}

export async function analyzeWithVirusTotal(messageId: string, url: string, silent = false): Promise<AnalysisValue | null> {
    const urlCacheKey = `vt-url:${url}`;
    const cachedUrlResult = getCachedResult<AnalysisValue>(urlCacheKey);
    if (cachedUrlResult) {
        if (!silent) safeToast("Loaded cached VirusTotal result", "success");
        return cachedUrlResult;
    }

    const apiKey = settings.store.virusTotalApiKey?.trim();
    const lookupFirst = !apiKey || settings.store.virusTotalLookupBeforeUpload;

    if (lookupFirst) {
        if (!silent) safeToast("Looking up file on VirusTotal...");

        const lookup = await Native.lookupVirusTotalFile(url, apiKey || undefined);

        if (lookup.sha256) {
            const cachedByHash = getCachedResult<AnalysisValue>(`vt-hash:${lookup.sha256}`);
            if (cachedByHash) {
                setCachedResult(urlCacheKey, cachedByHash, VT_CACHE_TTL_MS);
                if (!silent) safeToast("Loaded cached VirusTotal result", "success");
                return cachedByHash;
            }
        }

        if (lookup.status === 200 && lookup.data) {
            const stats = lookup.data?.data?.attributes?.last_analysis_stats;
            if (stats) {
                const value: AnalysisValue = { details: buildDetails(stats), timestamp: Date.now() };
                setCachedResult(urlCacheKey, value, VT_CACHE_TTL_MS);
                if (lookup.sha256) setCachedResult(`vt-hash:${lookup.sha256}`, value, VT_CACHE_TTL_MS);
                if (!silent) safeToast(`Found! mal:${stats.malicious} sus:${stats.suspicious} safe:${stats.harmless + stats.undetected}`, "success");
                return value;
            }
        }

        // NEED APIKEY TO UPLOAD, FILE NOT FOUND
        if (!apiKey) {
            if (!silent) safeToast("File not found on VirusTotal. Set an API key in settings to upload & scan.", "critical");
            return null;
        }

        if (!silent) safeToast("File not cached. Uploading to VirusTotal...");
    } else if (!silent) {
        safeToast("Uploading file to VirusTotal...");
    }

    const uploadResult = await Native.makeVirusTotalRequest(apiKey, url);

    if (uploadResult.status !== 200) {
        if (!silent) safeToast("Failed to upload file to VirusTotal.", "critical");
        return null;
    }

    const analysisId = uploadResult.analysisId;
    if (!analysisId) {
        if (!silent) safeToast("Could not get analysis ID from VirusTotal.", "critical");
        return null;
    }

    if (!silent) safeToast("Fetching VirusTotal report...");

    const reportData = await waitForVirusTotalReport(apiKey, analysisId, silent);
    if (!reportData) {
        if (!silent) {
            safeToast("VirusTotal analysis is queued. Try again in a few seconds.");
        }
        return {
            details: [{ message: "[VT] File uploaded successfully. Analysis is still pending.", type: "neutral" }],
            timestamp: Date.now()
        };
    }

    const stats = reportData?.data?.attributes?.last_analysis_stats;
    if (!stats) {
        if (!silent) safeToast("Could not parse VirusTotal report.", "critical");
        return null;
    }

    const value: AnalysisValue = { details: buildDetails(stats), timestamp: Date.now() };
    setCachedResult(urlCacheKey, value, VT_CACHE_TTL_MS);
    return value;
}
