/*
 * Vencord, a Discord client mod
 * Copyright (c) 2025 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { IpcMainInvokeEvent } from "electron";

import { fetchWithTimeout } from "../../nativeFetch";

export async function lookupDangeCordProfile(_: IpcMainInvokeEvent, apiKey: string, memberId: string) {
    if (!/^\d{17,20}$/.test(memberId)) {
        return { status: 400, data: "Invalid Discord user ID" };
    }

    try {
        const vtUrl = `https://dangercord.com/api/v1/user/${encodeURIComponent(memberId)}`;
        const res = await fetchWithTimeout(vtUrl, {
            headers: {
                "Authorization": `Bearer ${apiKey}`,
            }
        }, 15_000);

        if (!res.ok) {
            const errorBody = await res.text();
            return { status: res.status, data: errorBody };
        }

        const data = await res.json();
        return { status: 200, data };
    } catch (e) {
        return { status: -1, data: String(e) };
    }
}
