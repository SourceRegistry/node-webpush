'use strict';

import {
    DEFAULT_MAX_BODY_SIZE,
    DEFAULT_RS,
    DEFAULT_TTL,
    MAX_RS,
    MIN_RS,
    SupportedContentEncoding,
    SupportedUrgency,
} from './constants.js';
import type {
    BinaryBody,
    FetchLike,
    FetchLikeInit,
    FetchLikeResponse,
    GenerateRequestOptions,
    PushSubscription,
    WebPushConfig,
    WebPushRequestDetails,
} from './types.js';
import {base64url} from './utils/base64url.js';
import {encryptAes128GcmBody} from './crypto/webpush-encryption.js';
import {GenerateHeaders, Validate} from "./vapid.js";

export class WebPushError extends Error {
    constructor(message: string, public readonly response: FetchLikeResponse) {
        super(message);
        this.name = 'WebPushError';
    }
}

function validateTopic(topic: string): void {
    if (!base64url.validate(topic)) throw new Error('Topic contains invalid characters; must be URL-safe base64 chars.');
    if (topic.length > 32) throw new Error('Topic must be <= 32 characters.');
}

function isGcmEndpoint(endpoint: string): boolean {
    return endpoint.startsWith('https://android.googleapis.com/gcm/send');
}

function isFcmEndpoint(endpoint: string): boolean {
    // Compare the parsed host: a substring match would send the API key to lookalike endpoints.
    return new URL(endpoint).hostname === 'fcm.googleapis.com';
}

/** RFC8030 section 8 requires HTTPS; plain HTTP is only tolerated on loopback, for local testing. */
function assertSecureEndpoint(endpoint: string): void {
    let url: URL;
    try {
        url = new URL(endpoint);
    } catch {
        throw new Error('You must pass a subscription with a valid endpoint URL.');
    }
    const isLoopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
        throw new Error('Subscription endpoint must use https: (http: is only allowed for localhost).');
    }
}

/**
 * Add caller headers that don't collide with the ones already set. Header names are
 * case-insensitive, so `ttl` next to `TTL` would be sent as one invalid combined value.
 * Content-Encoding is never taken from the caller: RFC8291 only allows `aes128gcm`.
 */
function mergeHeaders(own: Record<string, string>, extra: Record<string, string>): Record<string, string> {
    const ownNames = new Set(['content-encoding', ...Object.keys(own).map((name) => name.toLowerCase())]);
    const allowed = Object.entries(extra).filter(([name]) => !ownNames.has(name.toLowerCase()));
    return {...Object.fromEntries(allowed), ...own};
}

function getAudienceFromEndpoint(endpoint: string): string {
    return new URL(endpoint).origin;
}

function assertSupportedEncoding(e: string): void {
    if (!Object.values<string>(SupportedContentEncoding).includes(e)) throw new Error(`Unsupported content encoding: ${e}`);
}

function assertSupportedUrgency(u: string): void {
    if (!Object.values<string>(SupportedUrgency).includes(u)) throw new Error(`Unsupported urgency: ${u}`);
}

// Looks up the global on every call, so replacing `globalThis.fetch` later (mocks, instrumentation) works.
const defaultFetch: FetchLike = (input, init) => fetch(input, init);

export class WebPush {
    constructor(public readonly config: WebPushConfig) {
        Validate.subject(config.vapid.subject);
        Validate.keyPair(config.vapid.publicKey, config.vapid.privateKey);

        if (config.gcm?.apiKey != null && config.gcm.apiKey.length === 0) {
            throw new Error('The GCM/FCM API Key should be a non-empty string, null, or undefined.');
        }

        if (config.fetch != null && typeof config.fetch !== 'function') {
            throw new Error('config.fetch must be a function.');
        }
    }

    /**
     * Generate the request (endpoint + fetch init) to send a push message.
     *
     * - For `aes128gcm`, this produces an RFC8188 payload body (header block + encrypted records).
     * - For Web Push, defaults to a single record per RFC8291; multi-record requires `allowMultipleRecords: true`.
     */
    generateRequest(
        subscription: PushSubscription,
        payload?: string | Buffer | Uint8Array | null,
        options?: GenerateRequestOptions
    ): WebPushRequestDetails {
        if (!subscription?.endpoint || typeof subscription.endpoint !== 'string' || subscription.endpoint.length === 0) {
            throw new Error('You must pass a subscription with a valid endpoint URL.');
        }
        assertSecureEndpoint(subscription.endpoint);

        const timeToLive = options?.TTL ?? DEFAULT_TTL;
        if (!Number.isSafeInteger(timeToLive) || timeToLive < 0) throw new Error('TTL must be an integer >= 0.');

        const contentEncoding = options?.contentEncoding ?? SupportedContentEncoding.AES_128_GCM;
        assertSupportedEncoding(contentEncoding);

        const urgency = options?.urgency ?? SupportedUrgency.NORMAL;
        assertSupportedUrgency(urgency);

        const extraHeaders = options?.headers ?? {};

        // A Topic passed as a custom header has to meet the same rules as the option.
        const customTopic = Object.entries(extraHeaders).find(([name]) => name.toLowerCase() === 'topic')?.[1];
        const topic = options?.topic || customTopic;
        if (topic !== undefined) validateTopic(topic);

        const allowMultipleRecords = options?.allowMultipleRecords ?? false;
        const rs = options?.rs ?? DEFAULT_RS;
        if (!Number.isInteger(rs) || rs < MIN_RS || rs > MAX_RS) {
            throw new Error(`rs must be an integer between ${MIN_RS} and ${MAX_RS}.`);
        }

        const finalRecordPadding = options?.finalRecordPadding ?? 0;

        const maxBodySize = options?.maxBodySize ?? DEFAULT_MAX_BODY_SIZE;
        if (typeof maxBodySize !== 'number' || !(maxBodySize > 0)) throw new Error('maxBodySize must be a number > 0.');

        const currentGcmKey = options?.gcmAPIKey ?? this.config.gcm?.apiKey ?? null;

        const vapidDetails = options?.vapidDetails === undefined ? this.config.vapid : options.vapidDetails;

        const headers: Record<string, string> = {
            TTL: String(timeToLive),
            Urgency: urgency,
        };

        if (topic !== undefined) headers.Topic = topic;

        let body: BinaryBody | undefined;

        const hasPayload = payload != null && payload !== '';
        if (hasPayload) {
            if (!subscription.keys?.p256dh || !subscription.keys?.auth) {
                throw new Error("To send a payload, the subscription must include 'keys.p256dh' and 'keys.auth'.");
            }

            const payloadBuf =
                Buffer.isBuffer(payload) ? payload :
                    payload instanceof Uint8Array ? Buffer.from(payload) :
                        Buffer.from(payload, 'utf8');

            headers['Content-Type'] = 'application/octet-stream';

            const encBody = encryptAes128GcmBody({
                p256dh: subscription.keys.p256dh,
                auth: subscription.keys.auth,
                payload: payloadBuf,
                rs,
                allowMultipleRecords,
                finalRecordPadding,
            });

            if (encBody.length > maxBodySize) {
                throw new Error(
                    `Encrypted body too large: ${encBody.length} bytes, max is ${maxBodySize}. ` +
                    'Push services may reject larger bodies; raise maxBodySize only if yours accepts them.'
                );
            }

            body = encBody as BinaryBody;
            headers['Content-Encoding'] = SupportedContentEncoding.AES_128_GCM;
            headers['Content-Length'] = String(encBody.length);
        } else {
            headers['Content-Length'] = '0';
        }

        // Auth: GCM/FCM key OR VAPID
        const endpoint = subscription.endpoint;
        const gcm = isGcmEndpoint(endpoint);
        const fcm = isFcmEndpoint(endpoint);

        if (gcm) {
            if (currentGcmKey) headers.Authorization = `key=${currentGcmKey}`;
            else console.warn('GCM endpoint detected but no GCM API key provided.');
        } else if (vapidDetails) {
            const audience = getAudienceFromEndpoint(endpoint);
            const vapidHeaders = GenerateHeaders({
                audience,
                subject: vapidDetails.subject,
                publicKey: vapidDetails.publicKey,
                privateKey: vapidDetails.privateKey,
                contentEncoding,
            });

            const auth = vapidHeaders.get('Authorization');
            if (auth) headers.Authorization = auth;
        } else if (fcm && currentGcmKey) {
            headers.Authorization = `key=${currentGcmKey}`;
        }

        const init: FetchLikeInit = {
            method: 'POST',
            // Keep protocol-critical headers authoritative even when custom headers are supplied.
            headers: mergeHeaders(headers, extraHeaders),
            body,
            // Push services don't redirect. Following one could drop the message (302 becomes GET) yet
            // report success, or let a client-supplied endpoint reach internal hosts.
            redirect: 'manual',
        };

        return {endpoint, init};
    }

    /**
     * Method to send notification to subscribed device
     * @param subscription
     * @param payload
     * @param options
     */
    async notify(
        subscription: PushSubscription,
        payload?: string | Buffer | Uint8Array | null,
        options?: GenerateRequestOptions & { throwOnInvalidResponse?: boolean; fetch?: FetchLike },
    ): Promise<FetchLikeResponse> {
        const {endpoint, init} = this.generateRequest(subscription, payload, options);
        const fetchImpl: FetchLike = options?.fetch ?? this.config.fetch ?? defaultFetch;
        const res = await fetchImpl(endpoint, init);
        if (!res.ok && options?.throwOnInvalidResponse) throw new WebPushError('Received unexpected response code', res);
        return res;
    }
}
