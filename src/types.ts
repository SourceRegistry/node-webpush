'use strict';

import type { SupportedContentEncoding, SupportedUrgency } from './constants.js';

export type PushSubscription = {
    endpoint: string;
    keys?: {
        /** Base64url-encoded 65-byte uncompressed P-256 public key */
        p256dh: string;
        /** Base64url-encoded 16-byte auth secret */
        auth: string;
    };
};

/**
 * Response shape `notify()` actually depends on - deliberately not the global `Response` type.
 * A spec-compliant fetch implementation from outside lib.dom (undici's own `fetch` export is the
 * motivating case: its `Response` and lib.dom's `Response` are structurally near-identical at
 * runtime but not nominally assignable to each other in TS, e.g. `headers.entries()`'s iterator
 * type) still satisfies this without a consumer-side cast.
 */
export type FetchLikeResponse = {
    ok: boolean;
    status: number;
    statusText: string;
    text(): Promise<string>;
    headers: { get(name: string): string | null };
};

/**
 * A `Uint8Array` backed by a plain `ArrayBuffer`, which is what fetch's `BodyInit` accepts. Spelled via
 * `Uint8Array.from` because `Uint8Array<ArrayBuffer>` is a syntax error for consumers on TypeScript < 5.7.
 */
export type BinaryBody = ReturnType<typeof Uint8Array.from>;

/**
 * Request init shape `generateRequest()` actually builds - deliberately not the global
 * `RequestInit` type, for the same lib.dom-vs-undici reason as {@link FetchLikeResponse} (this
 * time on `body`'s `FormData` member: DOM's and undici's `FormData` classes aren't mutually
 * assignable). `body` only ever needs to hold the encrypted payload bytes - nothing here ever
 * constructs a FormData, Blob, or ReadableStream body.
 */
export type FetchLikeInit = {
    method?: string;
    headers?: Record<string, string>;
    body?: BinaryBody | string | null;
    redirect?: 'follow' | 'error' | 'manual';
};

/**
 * A fetch-like function. Deliberately looser than `typeof fetch` for the same reason as
 * {@link FetchLikeResponse} - so alternatives like undici's `fetch` (or any other spec-compliant
 * implementation) are assignable as-is. `input` is narrowed to `string | URL` (dropping
 * `Request`) because that's genuinely all `notify()` ever passes - `generateRequest()`'s
 * `endpoint` is always a plain string - and lib.dom's `Request` vs. undici's own aren't
 * mutually assignable (undici's requires `duplex`), which would otherwise force a
 * consumer-side cast for no real gain: nothing here ever constructs a `Request` object.
 *
 * A plain `FetchLikeInit` (not the global `RequestInit`) for the same reason, and to keep
 * `generateRequest()`'s own return type consistent with what gets passed to it - see
 * {@link FetchLikeInit}. `generateRequest()`'s returned `init` is usable as a real `RequestInit`
 * unchanged (its fields are a subset), and the global `fetch` is assignable to `FetchLike`.
 */
export type FetchLike = (input: string | URL, init?: FetchLikeInit) => Promise<FetchLikeResponse>;

export type WebPushConfig = {
    vapid: {
        publicKey: string;  // base64url, 65 bytes (uncompressed P-256)
        privateKey: string; // base64url, 32 bytes (P-256 scalar)
        subject: string | URL; // https: or mailto:
    };
    gcm?: {
        apiKey?: string | null;
    };

    /**
     * Override for the `fetch` implementation `notify()` uses to send the request.
     * Defaults to the global `fetch`. Useful in runtimes without one, or to plug in
     * a wrapped/instrumented fetch (retries, logging, proxying, etc.) - or to route around a
     * host environment (e.g. a dev server) that's replaced the global `fetch` with something
     * that mishandles the manually-set Content-Length header `generateRequest()` always sends.
     */
    fetch?: FetchLike;
};

export type GenerateRequestOptions = {
    headers?: Record<string, string>;
    gcmAPIKey?: string | null;
    vapidDetails?: WebPushConfig['vapid'] | null;

    /** Non-negative integer, in seconds. */
    TTL?: number;
    contentEncoding?: SupportedContentEncoding | `${SupportedContentEncoding}`;
    urgency?: SupportedUrgency | `${SupportedUrgency}`;
    topic?: string;

    /**
     * RFC8188 compliance knob (aes128gcm only):
     * - Web Push RFC8291 requires a single record; this stays `false` by default.
     * - Set to `true` only if you intentionally want multi-record RFC8188 payload bodies.
     */
    allowMultipleRecords?: boolean;

    /**
     * RFC8188 record size (`rs`) in octets (ciphertext record size).
     * Must be between 18 and 2^32 - 1. For a single record it must also exceed
     * payload + `finalRecordPadding` + 17 octets (RFC8291 section 4).
     */
    rs?: number;

    /**
     * Optional number of 0x00 bytes inserted *after* the padding delimiter in the final record.
     * Usually 0 for Web Push. The padded record must still fit in `rs`.
     */
    finalRecordPadding?: number;

    /**
     * Largest encrypted body to allow, in octets. Defaults to 4096, the most every push service has
     * to accept; that leaves 3993 octets for payload plus padding. Raise it (together with `rs`)
     * only for a push service known to accept more.
     */
    maxBodySize?: number;
};

export type WebPushRequestDetails = {
    endpoint: string;
    init: FetchLikeInit;
};
