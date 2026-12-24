import { describe, it, expect, vi } from "vitest";
import crypto from "crypto";
import http from "http";
import type { AddressInfo } from "net";

import { WebPush, WebPushError, VAPID, SupportedContentEncoding, type PushSubscription } from "../src";

function makeValidSubscription(endpoint: string): PushSubscription {
    const ecdh = crypto.createECDH("prime256v1");
    ecdh.generateKeys();

    return {
        endpoint,
        keys: {
            p256dh: ecdh.getPublicKey().toString("base64url"),
            auth: crypto.randomBytes(16).toString("base64url"),
        },
    };
}

function makeWebPush() {
    const vapidKeys = VAPID.GenerateKeys();
    return new WebPush({
        vapid: {
            subject: "mailto:test@example.com",
            publicKey: vapidKeys.publicKey,
            privateKey: vapidKeys.privateKey,
        },
        gcm: { apiKey: "test-gcm-key" },
    });
}

describe("Negative and security regression cases", () => {
    it("rejects empty GCM/FCM API keys in constructor", () => {
        const vapidKeys = VAPID.GenerateKeys();

        expect(
            () =>
                new WebPush({
                    vapid: {
                        subject: "mailto:test@example.com",
                        publicKey: vapidKeys.publicKey,
                        privateKey: vapidKeys.privateKey,
                    },
                    gcm: { apiKey: "" },
                })
        ).toThrow(/non-empty string/i);
    });

    it("rejects invalid TTL and rs values", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("https://example.com/push");

        expect(() => wp.generateRequest(sub, "hello", { TTL: -1 })).toThrow(/TTL/i);
        expect(() =>
            wp.generateRequest(sub, "hello", {
                contentEncoding: SupportedContentEncoding.AES_128_GCM,
                rs: 17,
            })
        ).toThrow(/rs/i);
    });

    it("rejects payload sends without required subscription keys", () => {
        const wp = makeWebPush();
        const sub: PushSubscription = { endpoint: "https://example.com/push" };

        expect(() => wp.generateRequest(sub, "hello")).toThrow(/keys\.p256dh/i);
    });

    it("does not leak API key auth to non-FCM endpoints when VAPID is disabled", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("https://example.com/push");

        const { init } = wp.generateRequest(sub, "hello", {
            vapidDetails: null,
            gcmAPIKey: "should-not-be-used",
            contentEncoding: SupportedContentEncoding.AES_128_GCM,
        });

        const headers = init.headers as Record<string, string>;
        expect(headers["Authorization"]).toBeUndefined();
    });

    it("rejects invalid endpoint URLs when VAPID audience cannot be derived", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("not-a-url");

        expect(() => wp.generateRequest(sub, "hello")).toThrow();
    });

    it("ensures mandatory headers override conflicting user-provided values", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("https://example.com/push");

        const { init } = wp.generateRequest(sub, "hello", {
            contentEncoding: SupportedContentEncoding.AES_128_GCM,
            headers: {
                Authorization: "attacker-token",
                "Content-Encoding": "plaintext",
                TTL: "999",
            },
            TTL: 60,
        });

        const headers = init.headers as Record<string, string>;
        expect(headers["Authorization"]).not.toBe("attacker-token");
        expect(headers["Content-Encoding"]).toBe("aes128gcm");
        expect(headers["TTL"]).toBe("60");
    });

    it("drops custom headers that collide in a different case, keeping unrelated ones", () => {
        const { init } = makeWebPush().generateRequest(makeValidSubscription("https://example.com/push"), "hello", {
            TTL: 60,
            headers: { ttl: "999", urgency: "low", authorization: "other", "content-encoding": "gzip", "X-Custom": "yes" },
        });

        const headers = new Headers(init.headers);
        expect(headers.get("ttl")).toBe("60");
        expect(headers.get("urgency")).toBe("normal");
        expect(headers.get("authorization")).toMatch(/^vapid t=[^,]+, k=[^,]+$/);
        expect(headers.get("content-encoding")).toBe("aes128gcm");
        expect(headers.get("x-custom")).toBe("yes");
    });

    it("keeps a custom Authorization header when the library sets none", () => {
        const { init } = makeWebPush().generateRequest(makeValidSubscription("https://example.com/push"), "hello", {
            vapidDetails: null,
            headers: { authorization: "custom" },
        });
        expect(new Headers(init.headers).get("authorization")).toBe("custom");
    });

    it.each([1.5, 1e21, NaN, Infinity])("rejects TTL %s, which is not 1*DIGIT", (TTL) => {
        const sub = makeValidSubscription("https://example.com/push");
        expect(() => makeWebPush().generateRequest(sub, "hello", { TTL })).toThrow(/TTL/);
    });

    it("rejects rs values that do not fit in 32 bits", () => {
        const sub = makeValidSubscription("https://example.com/push");
        expect(() => makeWebPush().generateRequest(sub, "hello", { rs: 2 ** 32 + 18 })).toThrow(/rs must be/);
    });

    it("requires rs to be strictly greater than payload + padding + 17 for a single record", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("https://example.com/push");
        const send = (size: number, finalRecordPadding: number) => () =>
            wp.generateRequest(sub, Buffer.alloc(size, 1), { rs: 100, finalRecordPadding });

        expect(send(82, 0)).not.toThrow();
        expect(send(83, 0)).toThrow(/too large/i);
        expect(send(80, 2)).not.toThrow();
        expect(send(80, 3)).toThrow(/too large/i);
    });

    it("rejects final-record padding that overflows rs in multi-record mode", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("https://example.com/push");
        const send = (finalRecordPadding: number) => () =>
            wp.generateRequest(sub, Buffer.alloc(90, 1), { rs: 100, allowMultipleRecords: true, finalRecordPadding });

        // 83 bytes in the first record leaves 7 in the last one.
        expect(send(76)).not.toThrow();
        expect(send(77)).toThrow(/finalRecordPadding too large/);
    });

    it("only accepts http endpoints on loopback", () => {
        const wp = makeWebPush();
        const send = (endpoint: string) => () => wp.generateRequest(makeValidSubscription(endpoint), "hello");

        expect(send("http://push.example.com/x")).toThrow(/https/);
        expect(send("http://localhost.example.com/x")).toThrow(/https/);
        expect(send("http://localhost:8080/x")).not.toThrow();
        expect(send("http://127.0.0.1:8080/x")).not.toThrow();
        expect(send("http://[::1]:8080/x")).not.toThrow();
    });

    it.each([
        "https://evil.example/fcm.googleapis.com",
        "https://fcm.googleapis.com.evil.example/fcm/send/x",
        "https://fcm.googleapis.com@evil.example/fcm/send/x",
    ])("does not leak the API key to lookalike FCM endpoint %s", (endpoint) => {
        const { init } = makeWebPush().generateRequest(makeValidSubscription(endpoint), "hello", { vapidDetails: null });
        expect(init.headers?.Authorization).toBeUndefined();
    });

    it("limits VAPID expiration to 24 real hours across a DST change", () => {
        const originalTz = process.env.TZ;
        process.env.TZ = "Europe/Amsterdam";
        vi.useFakeTimers({ now: Date.parse("2026-10-24T12:00:00Z") });
        try {
            const now = Date.now() / 1000;
            expect(() => VAPID.Validate.expiration(now + 24 * 3600 + 60)).toThrow(/24 hours/);
            expect(() => VAPID.Validate.expiration(now + 24 * 3600 - 60)).not.toThrow();
        } finally {
            vi.useRealTimers();
            if (originalTz === undefined) delete process.env.TZ;
            else process.env.TZ = originalTz;
        }
    });

    it("rejects VAPID expirations that are not in the future", () => {
        const now = Math.floor(Date.now() / 1000);
        expect(() => VAPID.Validate.expiration(0)).toThrow(/future/);
        expect(() => VAPID.Validate.expiration(now - 1)).toThrow(/future/);
        expect(() => VAPID.Validate.expiration(now + 60)).not.toThrow();
    });

    it("rejects VAPID keys that do not form a pair, in the constructor and per call", () => {
        const subject = "mailto:test@example.com";
        const mismatched = {
            subject,
            publicKey: VAPID.GenerateKeys().publicKey,
            privateKey: VAPID.GenerateKeys().privateKey,
        };
        const sub = makeValidSubscription("https://example.com/push");

        expect(() => new WebPush({ vapid: mismatched })).toThrow(/does not match/);
        expect(() => makeWebPush().generateRequest(sub, "hello", { vapidDetails: mismatched })).toThrow(/does not match/);

        const zeroKey = Buffer.alloc(32).toString("base64url");
        expect(() => new WebPush({ vapid: { ...mismatched, privateKey: zeroKey } })).toThrow(/not a valid P-256/);
    });

    it("validates a Topic passed as a custom header", () => {
        const send = (headers: Record<string, string>, topic?: string) =>
            new Headers(
                makeWebPush().generateRequest(makeValidSubscription("https://example.com/push"), "hello", { headers, topic }).init.headers
            ).get("topic");

        expect(() => send({ topic: "not valid!" })).toThrow(/Topic/);
        expect(() => send({ Topic: "a".repeat(33) })).toThrow(/Topic/);
        expect(send({ topic: "news" })).toBe("news");
        expect(send({ topic: "news" }, "option-wins")).toBe("option-wins");
    });

    it("applies padding to an empty payload buffer", () => {
        const size = (finalRecordPadding: number) =>
            makeWebPush().generateRequest(makeValidSubscription("https://example.com/push"), Buffer.alloc(0), { finalRecordPadding })
                .init.body!.length;

        expect(size(0)).toBe(86 + 1 + 16);
        expect(size(50)).toBe(86 + 1 + 50 + 16);
    });

    it("limits the encrypted body to 4096 bytes unless maxBodySize is raised", () => {
        const wp = makeWebPush();
        const sub = makeValidSubscription("https://example.com/push");
        const send = (size: number, options = {}) => wp.generateRequest(sub, Buffer.alloc(size, 1), options).init.body!.length;

        expect(send(3993)).toBe(4096);
        expect(() => send(3994)).toThrow(/body too large/);
        expect(() => send(3993, { finalRecordPadding: 1 })).toThrow(/body too large/);
        expect(send(5000, { rs: 8192, maxBodySize: 8192 })).toBe(5103);
        expect(() => send(1, { maxBodySize: NaN })).toThrow(/maxBodySize/);
    });

    it.each([302, 307])("does not follow a %i redirect and reports it as a failure", async (status) => {
        const paths: (string | undefined)[] = [];
        const server = http.createServer((req, res) => {
            paths.push(req.url);
            if (req.url === "/push") res.writeHead(status, { location: "/internal" });
            res.end();
        });
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
        try {
            const sub = makeValidSubscription(`http://127.0.0.1:${(server.address() as AddressInfo).port}/push`);
            const res = await makeWebPush().notify(sub, "hello");
            expect(res.ok).toBe(false);
            expect(res.status).toBe(status);

            const error = await makeWebPush().notify(sub, "hello", { throwOnInvalidResponse: true }).catch((e) => e);
            expect(error).toBeInstanceOf(WebPushError);
            expect(error.name).toBe("WebPushError");
            expect(paths).toEqual(["/push", "/push"]);
        } finally {
            server.closeAllConnections();
            server.close();
        }
    });

    it("rejects malformed subscription keys but accepts standard base64", () => {
        const sub = makeValidSubscription("https://example.com/push");
        const keys = sub.keys!;
        const send = (override: Partial<typeof keys>) => () =>
            makeWebPush().generateRequest({ ...sub, keys: { ...keys, ...override } }, "hello");

        expect(send({ auth: "!!" + keys.auth })).toThrow(/auth must be base64url/);
        expect(send({ p256dh: keys.p256dh + " " })).toThrow(/p256dh must be base64url/);
        expect(send({ auth: crypto.randomBytes(15).toString("base64url") })).toThrow(/exactly 16/);
        expect(send({ auth: crypto.randomBytes(17).toString("base64url") })).toThrow(/exactly 16/);
        expect(
            send({
                auth: Buffer.from(keys.auth, "base64url").toString("base64"),
                p256dh: Buffer.from(keys.p256dh, "base64url").toString("base64"),
            })
        ).not.toThrow();
    });

    it("drops a custom Content-Encoding when there is no payload", () => {
        const { init } = makeWebPush().generateRequest({ endpoint: "https://example.com/push" }, null, {
            headers: { "content-encoding": "gzip" },
        });
        expect(new Headers(init.headers).has("content-encoding")).toBe(false);
    });
});
