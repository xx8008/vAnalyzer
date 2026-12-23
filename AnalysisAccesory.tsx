/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { useEffect, useMemo, useState } from "@webpack/common";
import { Message } from "@vencord/discord-types";

import { SafetyIcon } from "@components/Icons";

import { extractDomain, flagDomain, flagUrl, isSharedFileHost } from "./threatStore";
import { AnalysisValue, cl, extractCdnFileUrls, pruneMap } from "./utils";

type AnalysisSetter = (v: AnalysisValue | null | ((prev: AnalysisValue | null) => AnalysisValue | null)) => void;
const AnalysisSetters = new Map<string, AnalysisSetter>();

// buffer results that arrive before the component is ready
const PENDING_RESULT_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_RESULTS = 2000;

interface PendingResultEntry {
    analysis: AnalysisValue;
    createdAt: number;
}

const pendingResults = new Map<string, PendingResultEntry>();

function prunePendingResults(now: number) {
    pruneMap(pendingResults, entry => now - entry.createdAt > PENDING_RESULT_TTL_MS, MAX_PENDING_RESULTS);
}

function mergeAnalysis(prev: AnalysisValue | null, data: AnalysisValue): AnalysisValue {
    if (!prev) return data;

    const seenMessages = new Set(prev.details.map(d => d.message));
    const newDetails = data.details.filter(d => !seenMessages.has(d.message));

    return {
        ...prev,
        details: [...prev.details, ...newDetails],
        timestamp: Date.now()
    };
}

export function handleAnalysis(messageId: string, data: AnalysisValue, sourceUrl?: string) {
    if (sourceUrl) {
        const isFileOrSharedHost = isSharedFileHost(sourceUrl) || extractCdnFileUrls([sourceUrl]).length > 0;
        const domain = extractDomain(sourceUrl);
        for (const detail of data.details) {
            if (detail.type === "malicious" || detail.type === "suspicious") {
                if (isFileOrSharedHost) {
                    flagUrl(sourceUrl, detail.type, detail.message);
                } else if (domain) {
                    flagDomain(domain, detail.type, detail.message);
                }
            }
        }
    }

    const setter = AnalysisSetters.get(messageId);
    if (setter) {
        setter(prev => mergeAnalysis(prev, data));
    } else {
        // component not ready yet, so we buffer it
        const now = Date.now();
        prunePendingResults(now);

        const existing = pendingResults.get(messageId);
        pendingResults.set(messageId, {
            analysis: mergeAnalysis(existing?.analysis ?? null, data),
            createdAt: now
        });
    }
}

export function flushPending(messageId: string, setter: AnalysisSetter) {
    const pendingEntry = pendingResults.get(messageId);
    if (pendingEntry) {
        pendingResults.delete(messageId);
        setter(prev => mergeAnalysis(prev, pendingEntry.analysis));
    }
}

function normalizeSearchText(value: string) {
    return value
        .toLowerCase()
        .normalize("NFKD")
        .replace(/[\u0300-\u036f]/g, "")
        .trim();
}

function ConnectedMembersPanel({ detail }: { detail: AnalysisValue["details"][number]; }) {
    const members = detail.discordConnectedMembers ?? [];
    const [query, setQuery] = useState("");

    const filteredMembers = useMemo(() => {
        const normalizedQuery = normalizeSearchText(query);
        if (!normalizedQuery) return members;

        return members.filter(member => {
            const username = normalizeSearchText(member.username);
            const activity = normalizeSearchText(member.activityName ?? "");
            const status = normalizeSearchText(member.status);
            return username.includes(normalizedQuery)
                || activity.includes(normalizedQuery)
                || status.includes(normalizedQuery);
        });
    }, [members, query]);

    return (
        <div className={cl("connected-members-panel")}>
            <div className={cl("connected-members-header")}>
                <span>Connected Members</span>
                <span className={cl("connected-members-count")}>
                    {filteredMembers.length}/{members.length}
                    {typeof detail.discordPresenceCount === "number" ? ` of ${detail.discordPresenceCount} online` : ""}
                </span>
            </div>
            <div className={cl("connected-members-search-wrap")}>
                <input
                    type="text"
                    className={cl("connected-members-search")}
                    value={query}
                    onChange={e => setQuery((e.target as HTMLInputElement).value)}
                    placeholder="Search user, status or activity..."
                />
            </div>
            <div className={cl("connected-members-list")}>
                {filteredMembers.length === 0 && (
                    <div className={cl("connected-members-empty")}>
                        No members match "{query}"
                    </div>
                )}
                {filteredMembers.map(member => (
                    <div key={`${member.id}-${member.username}`} className={cl("connected-member-row")}>
                        <div className={cl("connected-member-avatar-wrap")}>
                            <img
                                src={/^https:\/\//i.test(member.avatar_url) ? member.avatar_url : "https://cdn.discordapp.com/embed/avatars/0.png"}
                                alt={member.username}
                                className={cl("connected-member-avatar")}
                            />
                            <span className={`${cl("status-dot")} ${cl(`status-${member.status.toLowerCase()}`)}`} />
                        </div>
                        <div className={cl("connected-member-meta")}>
                            <div className={cl("connected-member-name")}>{member.username}</div>
                            {member.activityName && (
                                <div className={cl("connected-member-activity")}>{member.activityName}</div>
                            )}
                        </div>
                    </div>
                ))}
            </div>
        </div>
    );
}

export function AnalysisAccessory({ message }: { message: Message; }) {
    const [analysis, setAnalysis] = useState<AnalysisValue | null>(null);
    const [expanded, setExpanded] = useState(false);

    useEffect(() => {
        AnalysisSetters.set(message.id, setAnalysis);
        // clear any results that showed up too early
        flushPending(message.id, setAnalysis);
        return () => void AnalysisSetters.delete(message.id);
    }, [message.id]);

    useEffect(() => {
        if (!analysis) return;
        const hasWarning = analysis.details.some(d => d.type === "suspicious" || d.type === "malicious");
        if (hasWarning) setExpanded(true);
    }, [analysis]);

    const overallVerdict = useMemo(() => {
        if (!analysis?.details.length) return { label: null as string | null, severity: "neutral" as const, note: null as string | null };

        const details = analysis.details;
        const maliciousDetails = details.filter(d => d.type === "malicious");
        const hasSuspicious = details.some(d => d.type === "suspicious");
        const hasError = details.some(d => d.type === "error");
        const hasSafe = details.some(d => d.type === "safe");
        const vtClean = details.some(d => d.type === "safe" && /^\[VT\] Engines: 0 mal \/ 0 sus \/ \d+ safe$/.test(d.message));
        const onlyHaMalicious = maliciousDetails.length > 0 && maliciousDetails.every(d => d.message.startsWith("[HA]"));

        if (maliciousDetails.length > 0) {
            if (vtClean && onlyHaMalicious) {
                return { label: "SUS", severity: "suspicious" as const, note: "VT clean, HA flagged" };
            }
            return { label: "UNSAFE", severity: "malicious" as const, note: null };
        }
        if (hasSuspicious) {
            return { label: "SUS", severity: "suspicious" as const, note: null };
        }
        if (hasError && !hasSafe) {
            return { label: "ERROR", severity: "error" as const, note: null };
        }
        if (hasSafe) {
            return { label: "SAFE", severity: "safe" as const, note: null };
        }
        return { label: "INFO", severity: "neutral" as const, note: null };
    }, [analysis]);

    const getColorClass = (type: AnalysisValue["details"][number]["type"]) => {
        switch (type) {
            case "safe": return cl("safe");
            case "suspicious": return cl("suspicious");
            case "malicious": return cl("malicious");
            case "error": return cl("error");
            default: return cl("neutral");
        }
    };

    const renderConnectedMembers = (detail: AnalysisValue["details"][number]) => {
        if (!detail.discordConnectedMembers?.length) return null;

        return <ConnectedMembersPanel detail={detail} />;
    };

    if (!analysis) return null;

    if (!expanded) {
        return (
            <div className={`${cl("accessory")} ${cl("compact")}`} onClick={() => setExpanded(true)}>
                <SafetyIcon width={16} height={16} className={`${cl("icon")} ${getColorClass(overallVerdict.severity)}`} />
                {overallVerdict.label && (
                    <span className={`${cl("verdict")} ${cl(`verdict-${overallVerdict.severity}`)}`}>
                        {overallVerdict.label}
                    </span>
                )}
            </div>
        );
    }

    return (
        <div className={cl("accessory")}>
            <SafetyIcon
                width={16} height={16}
                className={`${cl("icon")} ${getColorClass(overallVerdict.severity)}`}
                onClick={() => setExpanded(false)}
                style={{ cursor: "pointer" }}
            />
            <div className={cl("results")}>
                <div className={cl("header")}>
                    <strong className={cl("title")}>Security Analysis:</strong>
                    {overallVerdict.label && (
                        <span className={`${cl("verdict")} ${cl(`verdict-${overallVerdict.severity}`)}`}>
                            {overallVerdict.label}
                        </span>
                    )}
                    {overallVerdict.note && (
                        <span className={cl("verdict-note")}>({overallVerdict.note})</span>
                    )}
                </div>
                {analysis.details.map((detail, i) => (
                    <div key={i} className={`${cl("detail")} ${getColorClass(detail.type)}`}>
                        {detail.message}
                        {renderConnectedMembers(detail)}
                    </div>
                ))}
                <button
                    onClick={() => setAnalysis(null)}
                    className={cl("dismiss")}
                >
                    Dismiss
                </button>
            </div>
        </div>
    );
}
