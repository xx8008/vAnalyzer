/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchFileBuffer, fetchWithTimeout, readResponseWithLimit } from "../../nativeFetch";

const MAX_MODULAR_RESPONSE_BYTES = 1 * 1024 * 1024;

export interface ModularScanModule {
    name: string;
    type: "file" | "url";
    method: string;
    url: string;
    headers: Record<string, string>;
    bodyType: "multipart" | "json" | "none";
    fileField: string;
    extraFields: Record<string, string>;
    jsonTemplate: string;
    autoScan: boolean;
    filter: { type: "none" | "contains" | "regex"; pattern: string; };
}

function replacePlaceholders(template: string, vars: Record<string, string>, escapeJson = false): string {
    let result = template;
    for (const [key, value] of Object.entries(vars)) {
        const safeValue = escapeJson ? JSON.stringify(value).slice(1, -1) : value;
        result = result.replaceAll(`{{${key}}}`, safeValue);
    }
    return result;
}

function sanitizeHeaderValue(value: string): string {
    return value.replace(/[\r\n]+/g, " ").trim();
}

function sanitizeFileName(name: string): string {
    const cleaned = (name || "file").replace(/[\r\n\0/\\]+/g, "_").trim();
    return cleaned || "file";
}

export async function executeModularScan(
    _: IpcMainInvokeEvent,
    module: ModularScanModule,
    fileUrl: string,
    fileName: string
) {
    try {
        const safeFileName = sanitizeFileName(fileName);
        const vars: Record<string, string> = {
            fileUrl,
            fileName: safeFileName,
            url: fileUrl,
        };

        const targetUrl = replacePlaceholders(module.url, vars);
        const parsedTarget = new URL(targetUrl);
        if (parsedTarget.protocol !== "https:" && parsedTarget.protocol !== "http:") {
            throw new Error(`Unsupported Modular Scan protocol: ${parsedTarget.protocol}`);
        }

        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(module.headers)) {
            const hk = sanitizeHeaderValue(replacePlaceholders(k, vars));
            if (!hk) continue;
            headers[hk] = sanitizeHeaderValue(replacePlaceholders(v, vars));
        }

        let body: any = undefined;

        if (module.bodyType === "multipart") {
            const formData = new FormData();

            if (module.type === "file" && module.fileField) {
                const { buffer, contentType } = await fetchFileBuffer(fileUrl);
                const file = new File([new Uint8Array(buffer)], safeFileName, { type: contentType });
                formData.append(module.fileField, file);
            }

            for (const [k, v] of Object.entries(module.extraFields)) {
                formData.append(replacePlaceholders(k, vars), replacePlaceholders(v, vars));
            }

            body = formData;
        } else if (module.bodyType === "json") {
            body = replacePlaceholders(module.jsonTemplate, vars, true);
            if (!headers["content-type"] && !headers["Content-Type"]) {
                headers["content-type"] = "application/json";
            }
        }

        const res = await fetchWithTimeout(parsedTarget.toString(), {
            method: module.method,
            headers: module.bodyType === "multipart"
                ? Object.fromEntries(Object.entries(headers).filter(([k]) => k.toLowerCase() !== "content-type"))
                : headers,
            body
        }, 20_000);

        const responseBuffer = await readResponseWithLimit(res, MAX_MODULAR_RESPONSE_BYTES);
        const responseText = responseBuffer.toString("utf-8");

        let responseJson = null;
        try { responseJson = JSON.parse(responseText); } catch { }

        return {
            status: res.status,
            ok: res.ok,
            body: responseText,
            json: responseJson
        };
    } catch (e) {
        return { status: -1, ok: false, body: String(e), json: null };
    }
}
