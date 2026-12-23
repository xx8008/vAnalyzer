/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchFileBuffer, fetchWithTimeout } from "../../nativeFetch";

const BASE_URL = "https://hybrid-analysis.com/api/v2";

export async function hybridAnalysisSearchHash(_: IpcMainInvokeEvent, apiKey: string, hash: string) {
    try {
        const res = await fetchWithTimeout(`${BASE_URL}/search/hash?hash=${encodeURIComponent(hash)}`, {
            headers: {
                "api-key": apiKey,
                "accept": "application/json"
            }
        }, 15_000);

        if (!res.ok) {
            const body = await res.text().catch(() => "");
            return { status: res.status, data: null, error: `HTTP ${res.status}: ${body}` };
        }

        const data = await res.json();
        return { status: 200, data };
    } catch (e) {
        return { status: -1, data: null, error: String(e) };
    }
}

export async function hybridAnalysisHashFile(_: IpcMainInvokeEvent, fileUrl: string) {
    try {
        const { sha256 } = await fetchFileBuffer(fileUrl);
        return { sha256 };
    } catch (e) {
        return { sha256: null, error: String(e) };
    }
}

export async function hybridAnalysisQuickScanUrl(_: IpcMainInvokeEvent, apiKey: string, url: string) {
    try {
        const formData = new FormData();
        formData.append("scan_type", "all");
        formData.append("url", url);

        const res = await fetchWithTimeout(`${BASE_URL}/quick-scan/url`, {
            method: "POST",
            headers: {
                "api-key": apiKey,
                "accept": "application/json"
            },
            body: formData
        }, 20_000);

        if (!res.ok) {
            const body = await res.text().catch(() => "");
            return { status: res.status, data: null, error: `HTTP ${res.status}: ${body}` };
        }

        const data = await res.json();
        return { status: 200, data };
    } catch (e) {
        return { status: -1, data: null, error: String(e) };
    }
}

export async function hybridAnalysisGetScan(_: IpcMainInvokeEvent, apiKey: string, scanId: string) {
    try {
        if (!/^[a-f0-9-]{8,64}$/i.test(scanId)) {
            return { status: -1, data: null, error: "Invalid Hybrid Analysis scan ID" };
        }

        const res = await fetchWithTimeout(`${BASE_URL}/quick-scan/${encodeURIComponent(scanId)}`, {
            headers: {
                "api-key": apiKey,
                "accept": "application/json"
            }
        }, 15_000);

        if (!res.ok) {
            const body = await res.text().catch(() => "");
            return { status: res.status, data: null, error: `HTTP ${res.status}: ${body}` };
        }

        const data = await res.json();
        return { status: 200, data };
    } catch (e) {
        return { status: -1, data: null, error: String(e) };
    }
}

export async function hybridAnalysisQuickScanFile(_: IpcMainInvokeEvent, apiKey: string, fileUrl: string, fileName: string) {
    try {
        const { buffer, contentType } = await fetchFileBuffer(fileUrl);
        const file = new File([new Uint8Array(buffer)], fileName || "uploaded-file", { type: contentType });

        const formData = new FormData();
        formData.append("scan_type", "all");
        formData.append("file", file);

        const res = await fetchWithTimeout(`${BASE_URL}/quick-scan/file`, {
            method: "POST",
            headers: {
                "api-key": apiKey,
                "accept": "application/json"
            },
            body: formData
        }, 30_000);

        if (!res.ok) {
            const body = await res.text().catch(() => "");
            return { status: res.status, data: null, error: `HTTP ${res.status}: ${body}` };
        }

        const data = await res.json();
        return { status: 200, data };
    } catch (e) {
        return { status: -1, data: null, error: String(e) };
    }
}
