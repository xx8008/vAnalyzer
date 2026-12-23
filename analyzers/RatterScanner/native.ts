/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchFileBuffer, fetchWithTimeout, readResponseWithLimit } from "../../nativeFetch";

export interface RatterScannerResult {
    hash: string;
    safe: boolean;
    automated_safe: boolean;
    malicious: boolean;
    fileName?: string;
    githubInfo?: {
        name?: string;
        owner?: string;
        projectName?: string;
        repoUrl?: string;
        downloadUrl?: string;
    };
}

const MAX_FILE_SIZE = 100 * 1024 * 1024;

export async function queryRatterScanner(_: IpcMainInvokeEvent, fileUrl: string): Promise<{ result?: RatterScannerResult; hash?: string; error?: string; }> {
    try {
        const { sha256 } = await fetchFileBuffer(fileUrl, MAX_FILE_SIZE);

        const res = await fetchWithTimeout(`https://api.ratterscanner.com/hash/${sha256}`, {
            headers: {
                "accept": "application/json",
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36"
            }
        }, 15_000);

        let data: any;
        try {
            const raw = await readResponseWithLimit(res, 1 * 1024 * 1024);
            data = JSON.parse(raw.toString("utf-8"));
        } catch {
            return { hash: sha256, error: `Invalid response from Ratter Scanner (HTTP ${res.status})` };
        }

        if (data?.error) return { hash: sha256, error: String(data.error) };
        if (!res.ok) return { hash: sha256, error: `Ratter Scanner returned HTTP ${res.status}` };

        const result = data?.results?.find((r: RatterScannerResult) => r?.hash?.toLowerCase() === sha256) ?? data?.results?.[0];
        if (!result) return { hash: sha256, error: "Ratter Scanner returned no results" };

        return { result, hash: sha256 };
    } catch (e) {
        return { error: String(e) };
    }
}
