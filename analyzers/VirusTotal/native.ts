/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchFileBuffer, fetchWithTimeout } from "../../nativeFetch";

const VT_FREE_UPLOAD_LIMIT = 32 * 1024 * 1024;

function generateAntiAbuseHeader(): string {
    const inner = Buffer.from("dont be evil").toString("base64");
    const timestamp = Date.now() / 1000;
    return Buffer.from(`15520747703-${inner}-${timestamp}`).toString("base64");
}

export async function lookupVirusTotalFile(_: IpcMainInvokeEvent, fileUrl: string, apiKey?: string) {
    try {
        const { sha256 } = await fetchFileBuffer(fileUrl);
        const trimmedKey = apiKey?.trim();

        // Prefer the official v3 API whenever the user provides a valid API key.
        const vtUrl = trimmedKey
            ? `https://www.virustotal.com/api/v3/files/${sha256}`
            : `https://www.virustotal.com/ui/files/${sha256}`;

        const headers: Record<string, string> = trimmedKey
            ? {
                "accept": "application/json",
                "x-apikey": trimmedKey
            }
            : {
                "accept": "application/json",
                "accept-language": "en-US,en;q=0.9",
                "content-type": "application/json",
                "x-tool": "vt-ui-main",
                "x-app-version": "v1x554x2",
                "x-vt-anti-abuse-header": generateAntiAbuseHeader(),
                "referer": "https://www.virustotal.com/",
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36"
            };

        const res = await fetchWithTimeout(vtUrl, { headers }, 15_000);

        if (!res.ok) {
            const errorBody = await res.text();
            return { status: res.status, data: null, sha256, errorBody };
        }

        const data = await res.json();
        return { status: 200, data, sha256 };
    } catch (e) {
        return { status: -1, data: null, sha256: null, errorBody: String(e) };
    }
}

export async function makeVirusTotalRequest(_: IpcMainInvokeEvent, apiKey: string, fileUrl: string) {
    try {
        const { buffer, contentType } = await fetchFileBuffer(fileUrl, VT_FREE_UPLOAD_LIMIT);
        const file = new File([new Uint8Array(buffer)], "uploaded-file", { type: contentType });

        const formData = new FormData();
        formData.append("file", file);

        const res = await fetchWithTimeout("https://www.virustotal.com/api/v3/files", {
            method: "POST",
            headers: { "x-apikey": apiKey },
            body: formData
        }, 30_000);

        const data = await res.json();
        return { status: res.status, data, analysisId: data?.data?.id };
    } catch (e) {
        return { status: -1, data: String(e) };
    }
}

export async function getVirusTotalFileReport(_: IpcMainInvokeEvent, apiKey: string, fileId: string) {
    try {
        const decodedString = Buffer.from(fileId, "base64").toString("utf-8");
        const hash = decodedString.split(":")[0]?.trim() ?? "";
        if (!/^(?:[a-f0-9]{32}|[a-f0-9]{64})$/i.test(hash)) {
            throw new Error("Invalid VirusTotal file hash in analysis ID");
        }

        const res = await fetchWithTimeout(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(hash)}`, {
            headers: { "x-apikey": apiKey }
        }, 15_000);

        if (!res.ok) throw new Error(`Failed to fetch file report: ${res.statusText}`);

        const data = await res.json();
        return { status: res.status, data };
    } catch (e) {
        return { status: -1, data: String(e) };
    }
}
