/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import type { AnalysisValue } from "../../utils";

const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/;
const MARKDOWN_LINK_RE = /\[([^\]]+)\]\((?:<)?([^\s)<>]+)(?:>)?\)/gi;

const MULTIPART_TLDS = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au",
    "com.br", "net.br", "org.br",
    "co.jp", "ne.jp", "or.jp",
    "co.nz", "co.za", "co.in", "com.mx", "com.tr", "com.cn", "com.tw", "com.sg"
]);

const FILE_LIKE_EXTENSIONS = new Set([
    "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "json", "md", "txt", "rtf",
    "png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico", "tif", "tiff",
    "mp4", "webm", "avi", "mkv", "wmv", "m4v", "mov",
    "mp3", "wav", "ogg", "flac", "aac", "m4a",
    "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "jar", "war",
    "exe", "dll", "so", "dylib", "msi", "msp", "bat", "cmd", "ps1", "vbs", "vbe",
    "scr", "pif", "hta", "lnk", "reg", "cpl", "msc", "wsf", "wsh", "jse",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
    "css", "scss", "sass", "less", "html", "htm", "xml", "yml", "yaml", "toml",
    "ini", "cfg", "conf", "env", "log", "sql", "lock", "map", "wasm", "bak", "tmp",
    "py", "pyc", "rs", "go", "java", "kt", "kts", "cs", "cpp", "c", "h", "hpp",
    "php", "rb", "pl", "lua", "swift", "vue", "svelte", "astro",
    "bin", "iso", "img", "apk", "ipa", "dmg", "pkg", "deb", "rpm", "sh"
]);

const DANGEROUS_EXTENSIONS = new Set([
    "exe", "scr", "pif", "hta", "vbs", "vbe", "wsf", "wsh", "lnk",
    "bat", "cmd", "ps1", "msi", "msp", "reg", "cpl", "msc", "jse",
    "chm", "iso", "img", "vhd", "vhdx", "appinstaller", "msix",
    "scf", "shb", "shs", "sct", "wsc", "application", "gadget"
]);

const DOUBLE_EXT_ONLY_DANGEROUS = new Set([
    "js", "mjs", "cjs", "py", "pyw", "jar", "war", "url", "svg"
]);

const HIGH_RISK_SCRIPT_EXTENSIONS = new Set([
    "scr", "pif", "hta", "vbs", "vbe", "wsf", "wsh", "lnk",
    "bat", "cmd", "ps1", "reg", "cpl", "msc", "jse",
    "chm", "iso", "img", "vhd", "vhdx", "appinstaller", "msix",
    "scf", "shb", "shs", "sct", "wsc", "application", "gadget"
]);

const DECOY_EXTENSIONS = new Set([
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico",
    "mp4", "mov", "avi", "mkv", "webm", "mp3", "wav", "ogg", "flac",
    "zip", "rar", "7z", "tar", "gz", "html", "htm", "jar"
]);

const PROTECTED_BRANDS: Array<{ name: string; label: string; domains: string[]; }> = [
    { name: "Discord", label: "discord", domains: ["discord.com", "discord.gg", "discordapp.com", "discord.new", "discord.gift"] },
    { name: "Steam", label: "steampowered", domains: ["steampowered.com", "steamcommunity.com"] },
    { name: "Steam Community", label: "steamcommunity", domains: ["steamcommunity.com", "steampowered.com"] },
    { name: "Roblox", label: "roblox", domains: ["roblox.com"] },
    { name: "GitHub", label: "github", domains: ["github.com"] },
    { name: "Google", label: "google", domains: ["google.com"] },
    { name: "Microsoft", label: "microsoft", domains: ["microsoft.com"] },
    { name: "Apple", label: "apple", domains: ["apple.com"] },
    { name: "Amazon", label: "amazon", domains: ["amazon.com"] },
    { name: "PayPal", label: "paypal", domains: ["paypal.com"] },
    { name: "MetaMask", label: "metamask", domains: ["metamask.io"] },
    { name: "Coinbase", label: "coinbase", domains: ["coinbase.com"] },
    { name: "Binance", label: "binance", domains: ["binance.com"] },
    { name: "Epic Games", label: "epicgames", domains: ["epicgames.com"] },
    { name: "Twitch", label: "twitch", domains: ["twitch.tv"] },
    { name: "YouTube", label: "youtube", domains: ["youtube.com"] },
    { name: "Twitter", label: "twitter", domains: ["twitter.com"] },
    { name: "Spotify", label: "spotify", domains: ["spotify.com"] },
    { name: "Netflix", label: "netflix", domains: ["netflix.com"] },
    { name: "Dropbox", label: "dropbox", domains: ["dropbox.com"] },
    { name: "Cloudflare", label: "cloudflare", domains: ["cloudflare.com"] },
    { name: "Telegram", label: "telegram", domains: ["telegram.org"] },
];

const SAFE_BRAND_DOMAINS = new Set([
    "discord.com", "discord.gg", "discord.media", "discord.new", "discord.gift",
    "discordapp.com", "discordapp.net", "discordcdn.com", "discordstatus.com", "dis.gd",
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamusercontent.com", "s.team",
    "roblox.com", "rbxcdn.com", "ro.blox.com",
    "github.com", "github.io", "github.dev", "githubusercontent.com", "githubassets.com", "git.io",
    "google.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "goo.gl", "g.co",
    "microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com", "msftauth.net",
    "apple.com", "icloud.com", "mzstatic.com", "apple.co",
    "amazon.com", "amazonaws.com", "amzn.to", "media-amazon.com",
    "paypal.com", "paypalobjects.com", "paypal.me",
    "metamask.io", "coinbase.com", "binance.com",
    "epicgames.com", "unrealengine.com", "fortnite.com",
    "twitch.tv", "ttvnw.net", "jtvnw.net",
    "youtube.com", "youtu.be", "ytimg.com", "youtube-nocookie.com",
    "twitter.com", "x.com", "t.co", "twimg.com",
    "spotify.com", "scdn.co", "spoti.fi",
    "netflix.com", "nflxext.com",
    "dropbox.com", "dropboxusercontent.com",
    "cloudflare.com", "cloudflareinsights.com", "cf-ipfs.com",
    "telegram.org", "t.me", "telegram.me"
]);

const SCAM_BRAND_KEYWORDS = ["nitro", "gift", "airdrop", "verify", "claim", "free", "login", "signin", "security", "support", "bonus", "reward", "trade", "drop"];

const CONFUSABLE_MAP: Record<string, string> = {
    // Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u0432": "b", "\u043C": "m", "\u043D": "h", "\u0442": "t", "\u0454": "e",
    "\u0501": "d", "\u051B": "q", "\u051D": "w", "\u04CF": "l", "\u04BB": "h",
    // Greek
    "\u03B1": "a", "\u03B5": "e", "\u03B9": "i", "\u03BA": "k", "\u03BC": "m",
    "\u03BD": "v", "\u03BF": "o", "\u03C1": "p", "\u03C4": "t", "\u03C5": "u",
    "\u03C7": "x", "\u03C9": "w", "\u03B2": "b", "\u03B7": "n", "\u03C3": "c",
    // Digits commonly used as homoglyphs
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"
};

function getRegistrableDomain(hostname: string): string {
    const clean = hostname.toLowerCase().replace(/\.$/, "");
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = parts.slice(-2).join(".");
    if (MULTIPART_TLDS.has(lastTwo) && parts.length >= 3) {
        return parts.slice(-3).join(".");
    }
    return lastTwo;
}

function getRegistrableLabel(hostname: string): string {
    const reg = getRegistrableDomain(hostname);
    return reg.split(".")[0] ?? reg;
}

function isDomainOrSubdomain(hostname: string, target: string): boolean {
    const h = hostname.toLowerCase();
    const t = target.toLowerCase();
    return h === t || h.endsWith("." + t);
}

function isSafeBrandDomain(hostname: string): boolean {
    const reg = getRegistrableDomain(hostname);
    return SAFE_BRAND_DOMAINS.has(reg);
}

function toSkeleton(input: string): string {
    let out = "";
    for (const ch of input.toLowerCase()) {
        out += CONFUSABLE_MAP[ch] ?? ch;
    }
    return out
        .replace(/rn/g, "m")
        .replace(/vv/g, "w")
        .replace(/cl/g, "d")
        .replace(/ii/g, "u");
}

function levenshtein(a: string, b: string): number {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    const prev = new Array<number>(b.length + 1);
    const curr = new Array<number>(b.length + 1);
    for (let j = 0; j <= b.length; j++) prev[j] = j;

    for (let i = 1; i <= a.length; i++) {
        curr[0] = i;
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
        }
        for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
    }

    return prev[b.length];
}

function isPrivateIpv4(ip: string): boolean {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    const [a, b] = parts;
    return a === 10
        || a === 127
        || a === 0
        || (a === 169 && b === 254)
        || (a === 172 && b >= 16 && b <= 31)
        || (a === 192 && b === 168);
}

function isStandardIpv4(host: string): boolean {
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
    return host.split(".").every(p => {
        const n = Number(p);
        return n >= 0 && n <= 255;
    });
}

function isObfuscatedIpv4(host: string): boolean {
    if (/^\d+$/.test(host)) return true;
    if (/^0x[0-9a-f]+$/i.test(host)) return true;
    if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$/i.test(host) && !isStandardIpv4(host)) {
        return true;
    }
    return false;
}

function isPrivateIpv6(host: string): boolean {
    const bare = host.replace(/^\[|\]$/g, "").toLowerCase();
    return bare === "::1" || bare.startsWith("fe80:") || bare.startsWith("fc") || bare.startsWith("fd");
}

function hasMixedScripts(text: string): boolean {
    const hasLatin = /[a-z]/i.test(text);
    const hasCyrillic = /[\u0400-\u04FF]/.test(text);
    const hasGreek = /[\u0370-\u03FF]/.test(text);
    return hasLatin && (hasCyrillic || hasGreek);
}

function hasNonAscii(text: string): boolean {
    return /[^\x00-\x7F]/.test(text);
}

function parseUrlLoose(raw: string): URL | null {
    try {
        return new URL(raw);
    } catch {
        try {
            return new URL(`https://${raw}`);
        } catch {
            return null;
        }
    }
}

export function isLikelyUrl(candidate: string): boolean {
    const trimmed = candidate.trim();
    if (!trimmed) return false;

    const hasExplicitScheme = /^https?:\/\//i.test(trimmed);
    const hasWww = /^www\./i.test(trimmed);

    if (hasExplicitScheme || hasWww) {
        const parsed = parseUrlLoose(trimmed);
        if (!parsed || !parsed.hostname) return false;
        const host = parsed.hostname.toLowerCase();
        return host.includes(".") || isObfuscatedIpv4(host) || host.startsWith("[");
    }

    // Bare domain candidate: reject obvious filenames, code refs, and version strings
    if (/^v?\d+(?:\.\d+)+$/i.test(trimmed)) return false;

    const parsed = parseUrlLoose(trimmed);
    if (!parsed || !parsed.hostname) return false;

    const host = parsed.hostname.toLowerCase();
    if (!host.includes(".")) return false;
    if (isStandardIpv4(host)) return !isPrivateIpv4(host);

    const parts = host.split(".");
    const tld = parts[parts.length - 1] ?? "";
    const hasPathOrQuery = /[/?#]/.test(trimmed);

    if (!/^[a-z\u00C0-\u024F\u0370-\u04FF]{2,}$|^xn--[a-z0-9-]+$/i.test(tld)) return false;
    if (!hasPathOrQuery && FILE_LIKE_EXTENSIONS.has(tld.toLowerCase())) return false;

    return true;
}

export function analyzeUrlHeuristics(url: string): AnalysisValue | null {
    const details: AnalysisValue["details"] = [];
    const seen = new Set<string>();
    const add = (message: string, type: AnalysisValue["details"][number]["type"]) => {
        if (seen.has(message)) return;
        seen.add(message);
        details.push({ message, type });
    };

    if (BIDI_OVERRIDE_RE.test(url)) {
        add("[Heuristic] URL contains bidirectional override characters (possible spoofing)", "malicious");
    } else if (ZERO_WIDTH_RE.test(url)) {
        add("[Heuristic] URL contains hidden zero-width characters", "suspicious");
    }

    const parsed = parseUrlLoose(url);
    if (!parsed) return details.length ? { details, timestamp: Date.now() } : null;

    const rawHost = parsed.hostname.toLowerCase();
    const rawHostForScriptCheck = (() => {
        const match = url.match(/^(?:https?:\/\/)?(?:[^/@?#]+@)?([^/?#:]+)/i);
        return match?.[1] ?? rawHost;
    })();

    // Basic-auth / @ spoofing (e.g. https://discord.com@evil.tld)
    if (parsed.username || parsed.password) {
        const userInfo = decodeURIComponent(`${parsed.username}${parsed.password ? `:${parsed.password}` : ""}`);
        if (userInfo.includes(".")) {
            add(`[Heuristic] URL uses deceptive "@" authority spoofing ("${userInfo}" → ${rawHost})`, "malicious");
        } else {
            add(`[Heuristic] URL contains embedded credentials targeting ${rawHost}`, "suspicious");
        }
    }

    // IP-literal hostnames (check raw host before URL normalization for decimal/hex/octal IPv4)
    if (isObfuscatedIpv4(rawHostForScriptCheck) || isObfuscatedIpv4(rawHost)) {
        add(`[Heuristic] URL uses an obfuscated IPv4 hostname (${rawHostForScriptCheck})`, "malicious");
    } else if (isStandardIpv4(rawHost)) {
        if (!isPrivateIpv4(rawHost)) {
            add(`[Heuristic] URL points directly to a public IP address (${rawHost})`, "suspicious");
        }
    } else if (rawHost.startsWith("[") && !isPrivateIpv6(rawHost)) {
        add(`[Heuristic] URL points directly to a public IPv6 address (${rawHost})`, "suspicious");
    }

    // Punycode & IDN homoglyphs
    const labels = rawHost.split(".");
    const hasPunycode = labels.some(l => l.startsWith("xn--"));
    if (hasPunycode) {
        add(`[Heuristic] Internationalized (punycode) domain detected: ${rawHost}`, "suspicious");
    }

    if (hasMixedScripts(rawHostForScriptCheck)) {
        add(`[Heuristic] Homoglyph warning: domain mixes character scripts (${rawHostForScriptCheck})`, "malicious");
    } else if (hasNonAscii(rawHostForScriptCheck) && !hasPunycode) {
        add(`[Heuristic] Domain contains non-ASCII characters (${rawHostForScriptCheck})`, "suspicious");
    }

    // Typosquatting / brand impersonation (skip legitimate brand domains)
    if (!isStandardIpv4(rawHost) && !rawHost.startsWith("[") && !isSafeBrandDomain(rawHost)) {
        const displayHost = hasNonAscii(rawHostForScriptCheck) ? rawHostForScriptCheck.toLowerCase() : rawHost;
        const regDomain = getRegistrableDomain(displayHost);
        const regLabel = getRegistrableLabel(displayHost);
        const regLabelSkeleton = toSkeleton(regLabel);
        const rawHostSkeleton = toSkeleton(rawHostForScriptCheck);
        const regParts = regDomain.split(".");
        const regSubLabels = displayHost.slice(0, Math.max(0, displayHost.length - regDomain.length)).toLowerCase();

        for (const brand of PROTECTED_BRANDS) {
            // Skip exact matches (already covered by SAFE_BRAND_DOMAINS, extra guard)
            if (brand.domains.some(d => isDomainOrSubdomain(rawHost, d))) continue;

            // Brand's full domain embedded in a subdomain or host (e.g. discord.com.evil.xyz)
            if (brand.domains.some(d => regSubLabels.includes(d))) {
                add(`[Heuristic] Possible ${brand.name} spoof: "${regSubLabels.replace(/\.$/, "")}" on ${regDomain}`, "malicious");
                break;
            }

            // Skeleton exact match against brand label (e.g. d1scord.com, dlscord.com, discоrd.com)
            if (regLabelSkeleton === brand.label) {
                const isExactSameLabelDifferentTld = regLabel === brand.label;
                if (isExactSameLabelDifferentTld && regParts.length >= 2) {
                    add(`[Heuristic] Lookalike domain uses "${brand.label}" on unexpected TLD (${regDomain})`, "suspicious");
                } else {
                    add(`[Heuristic] Possible ${brand.name} homoglyph/lookalike domain (${regDomain})`, "malicious");
                }
                break;
            }

            // Hyphenated / keyword combo containing the brand (e.g. discord-nitro.gift, steamcommunity-trade.xyz)
            const hasBrandInDomain = regLabel.includes(brand.label) || rawHostSkeleton.includes(brand.label);
            if (hasBrandInDomain && SCAM_BRAND_KEYWORDS.some(kw => rawHost.includes(kw))) {
                add(`[Heuristic] Suspicious ${brand.name}-themed domain (${regDomain})`, "malicious");
                break;
            }

            // Close Levenshtein match on skeleton label (typosquatting)
            const maxDist = brand.label.length >= 10 ? 2 : brand.label.length >= 5 ? 1 : 0;
            if (maxDist > 0 && Math.abs(regLabelSkeleton.length - brand.label.length) <= maxDist) {
                const dist = levenshtein(regLabelSkeleton, brand.label);
                if (dist > 0 && dist <= maxDist) {
                    add(`[Heuristic] Possible ${brand.name} typosquat domain (${regDomain})`, "malicious");
                    break;
                }
            }
        }
    }

    return details.length > 0 ? { details, timestamp: Date.now() } : null;
}

export function analyzeMaskedLinks(text: string): AnalysisValue | null {
    if (!text || !text.includes("](")) return null;

    const details: AnalysisValue["details"] = [];
    const seen = new Set<string>();
    MARKDOWN_LINK_RE.lastIndex = 0;

    let match: RegExpExecArray | null;
    while ((match = MARKDOWN_LINK_RE.exec(text)) !== null) {
        const label = match[1]?.trim() ?? "";
        const target = match[2]?.trim() ?? "";
        if (!label || !target) continue;

        // Only inspect when the visible label itself looks like a URL or domain
        const labelCandidate = label
            .replace(/^<|>$/g, "")
            .replace(/[\u200B-\u200D\u2060\uFEFF]/g, "")
            .trim();
        if (!isLikelyUrl(labelCandidate)) continue;

        const labelUrl = parseUrlLoose(labelCandidate);
        const targetUrl = parseUrlLoose(target);
        if (!labelUrl || !targetUrl) continue;

        const labelDomain = getRegistrableDomain(labelUrl.hostname);
        const targetDomain = getRegistrableDomain(targetUrl.hostname);
        if (!labelDomain || !targetDomain || labelDomain === targetDomain) continue;

        const isTrustedLabel = isSafeBrandDomain(labelUrl.hostname);
        const msg = `[Heuristic] Masked link mismatch: displays "${labelDomain}" but links to "${targetDomain}"`;
        if (seen.has(msg)) continue;
        seen.add(msg);

        details.push({
            message: msg,
            type: isTrustedLabel ? "malicious" : "suspicious"
        });
    }

    return details.length > 0 ? { details, timestamp: Date.now() } : null;
}

export function analyzeFilenameHeuristics(fileName: string): AnalysisValue | null {
    if (!fileName) return null;

    const details: AnalysisValue["details"] = [];

    if (BIDI_OVERRIDE_RE.test(fileName)) {
        details.push({
            message: "[Heuristic] Filename contains bidirectional override (RTLO) character to disguise its extension",
            type: "malicious"
        });
    } else if (ZERO_WIDTH_RE.test(fileName)) {
        details.push({
            message: "[Heuristic] Filename contains hidden zero-width characters",
            type: "suspicious"
        });
    }

    // Strip zero-width chars and trailing dots/spaces (Windows extension trick) before parsing extensions
    const cleaned = fileName
        .replace(/[\u200B-\u200D\u2060\uFEFF]/g, "")
        .replace(/[\s.]+$/, "")
        .toLowerCase();
    const parts = cleaned.split(".").filter(Boolean);
    if (parts.length < 2) {
        return details.length > 0 ? { details, timestamp: Date.now() } : null;
    }

    const lastExt = parts[parts.length - 1];
    const prevExt = parts.length >= 3 ? parts[parts.length - 2] : null;

    if (DANGEROUS_EXTENSIONS.has(lastExt) || (DOUBLE_EXT_ONLY_DANGEROUS.has(lastExt) && prevExt && DECOY_EXTENSIONS.has(prevExt))) {
        if (prevExt && DECOY_EXTENSIONS.has(prevExt)) {
            details.push({
                message: `[Heuristic] Double extension detected (.${prevExt}.${lastExt}) in "${fileName}"`,
                type: "malicious"
            });
        } else if (HIGH_RISK_SCRIPT_EXTENSIONS.has(lastExt)) {
            details.push({
                message: `[Heuristic] High-risk script/executable file (.${lastExt}): "${fileName}"`,
                type: "suspicious"
            });
        } else {
            details.push({
                message: `[Heuristic] Executable installer/binary (.${lastExt}): "${fileName}" — verify source before running`,
                type: "neutral"
            });
        }
    }

    return details.length > 0 ? { details, timestamp: Date.now() } : null;
}
