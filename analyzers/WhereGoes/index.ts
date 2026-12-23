/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { PluginNative } from "@utils/types";

import { getCachedResult, setCachedResult } from "../../resultCache";
import { getThreat } from "../../threatStore";
import { getBlocklistReason, isBlocklisted } from "../../urlFilter";
import { AnalysisValue, extractDomain, safeToast } from "../../utils";
import { analyzeUrlHeuristics } from "../LocalHeuristics";

const Native = VencordNative.pluginHelpers.vAnalyzer as PluginNative<typeof import("./native")>;
const WHEREGOES_CACHE_TTL_MS = 10 * 60 * 1000;

export interface TraceHop {
    step: number;
    statusCode: number;
    url: string;
}

export interface WhereGoesDetailedResult {
    analysis: AnalysisValue | null;
    hops: TraceHop[];
    finalUrl: string | null;
}

function parseTraceHtml(html: string): TraceHop[] {
    const hops: TraceHop[] = [];
    const parser = new DOMParser();
    const doc = parser.parseFromString(html, "text/html");

    const rows = doc.querySelectorAll(".trace-results .row.details");

    for (const row of rows) {
        const numCell = row.querySelector(".cell.num");
        const statusCell = row.querySelector(".cell.status a, .cell.status");
        const urlCell = row.querySelector(".cell.url .no-crawl-url, .cell.url a[href]");

        const step = parseInt(numCell?.textContent?.trim() ?? "0", 10);
        const parsedStatus = parseInt(statusCell?.textContent?.trim() ?? "", 10);
        const statusCode = Number.isFinite(parsedStatus) ? parsedStatus : 0;

        let url = "";
        if (urlCell) {
            if (urlCell.classList.contains("no-crawl-url")) {
                url = urlCell.textContent?.replace(/\|/g, "").trim() ?? "";
            } else {
                url = urlCell.getAttribute("href") || (urlCell.textContent?.trim() ?? "");
            }
        }

        if (step > 0 && url && /^https?:\/\//i.test(url)) {
            hops.push({ step, statusCode, url });
        }
    }

    return hops;
}

function buildUrlDetails(hops: TraceHop[]): AnalysisValue["details"] {
    const details: AnalysisValue["details"] = [];

    if (hops.length === 0) {
        details.push({ message: "[WhereGoes] No redirects detected: direct URL", type: "safe" });
        return details;
    }

    const finalHop = hops[hops.length - 1];
    const redirectCount = hops.filter(h => h.statusCode >= 300 && h.statusCode < 400).length;
    const hasError = hops.some(h => h.statusCode >= 400);

    if (redirectCount > 0) {
        let redirectType: "malicious" | "suspicious" | "safe" | "error";
        if (hasError) {
            redirectType = "error";
        } else if (redirectCount > 3) {
            redirectType = "suspicious";
        } else {
            redirectType = "safe";
        }
        details.push({
            message: `[WhereGoes] ${redirectCount} redirect(s) -> ${finalHop.url}`,
            type: redirectType
        });
    } else {
        let directType: "malicious" | "safe" | "error";
        if (finalHop.statusCode >= 400) {
            directType = "error";
        } else {
            directType = "safe";
        }
        const statusLabel = finalHop.statusCode > 0 ? String(finalHop.statusCode) : "unknown";
        details.push({
            message: `[WhereGoes] Direct URL (${statusLabel})`,
            type: directType
        });
    }

    return details;
}

function inspectRedirectDestination(sourceUrl: string, hops: TraceHop[]): AnalysisValue["details"] {
    const details: AnalysisValue["details"] = [];
    const sourceDomain = extractDomain(sourceUrl);
    const seenDomains = new Set<string>([sourceDomain]);

    for (const hop of hops) {
        const hopDomain = extractDomain(hop.url);
        if (!hopDomain || seenDomains.has(hopDomain)) continue;
        seenDomains.add(hopDomain);

        if (isBlocklisted(hop.url)) {
            const reason = getBlocklistReason(hop.url) ?? "blocklist";
            details.push({
                message: `[Redirect] Destination ${hopDomain} is on ${reason}`,
                type: "malicious"
            });
        }

        const threat = getThreat(hop.url);
        if (threat) {
            details.push({
                message: `[Redirect] Destination ${hopDomain} is flagged as ${threat.level} (${threat.reasons[0] ?? "previous scan"})`,
                type: threat.level
            });
        }

        if (/^http:\/\//i.test(hop.url)) {
            details.push({
                message: `[Redirect] Redirects over insecure HTTP: ${hop.url}`,
                type: "suspicious"
            });
        }

        const heuristics = analyzeUrlHeuristics(hop.url);
        if (heuristics) {
            for (const d of heuristics.details) {
                details.push({
                    message: `[Redirect] ${d.message.replace(/^\[Heuristic\]\s*/, "")}`,
                    type: d.type
                });
            }
        }
    }

    return details;
}

export async function traceUrlDetailed(url: string, silent = false): Promise<WhereGoesDetailedResult> {
    const cacheKey = `wheregoes:${url}`;
    const cached = getCachedResult<WhereGoesDetailedResult>(cacheKey);
    if (cached) {
        if (!cached.hops.length) return cached;
        const redirectIssues = inspectRedirectDestination(url, cached.hops);
        if (!redirectIssues.length || !cached.analysis) return cached;
        const seen = new Set(cached.analysis.details.map(d => d.message));
        const extra = redirectIssues.filter(d => !seen.has(d.message));
        return extra.length
            ? { ...cached, analysis: { ...cached.analysis, details: [...cached.analysis.details, ...extra] } }
            : cached;
    }

    if (!silent) safeToast("Tracing URL redirects...");

    const result = await Native.traceUrl(url);

    if (result.debug) {
        console.log("[vAnalyzer] WhereGoes debug:", result.debug);
    }

    if (result.status !== 200 || !result.html) {
        if (!silent) safeToast(`Trace failed: ${result.error ?? "unknown error"}`, "critical");
        return { analysis: null, hops: [], finalUrl: null };
    }

    const hops = parseTraceHtml(result.html);

    if (hops.length === 0) {
        const directResult: WhereGoesDetailedResult = {
            analysis: { details: [{ message: "No redirects detected: direct URL", type: "safe" }], timestamp: Date.now() },
            hops: [],
            finalUrl: null
        };
        setCachedResult(cacheKey, directResult, WHEREGOES_CACHE_TTL_MS);
        return directResult;
    }

    const finalHop = hops[hops.length - 1];
    const details = buildUrlDetails(hops);
    const redirectIssues = inspectRedirectDestination(url, hops);
    if (redirectIssues.length > 0) {
        details.push(...redirectIssues);
    }

    const detailedResult: WhereGoesDetailedResult = {
        analysis: { details, timestamp: Date.now() },
        hops,
        finalUrl: finalHop?.url ?? null
    };
    setCachedResult(cacheKey, detailedResult, WHEREGOES_CACHE_TTL_MS);

    if (!silent) safeToast(`${hops.length} hop(s) found`, "success");
    return detailedResult;
}

export async function analyzeWithWhereGoes(url: string, silent = false): Promise<AnalysisValue | null> {
    const result = await traceUrlDetailed(url, silent);
    return result.analysis;
}
