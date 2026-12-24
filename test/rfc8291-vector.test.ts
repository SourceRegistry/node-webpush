import { afterEach, describe, expect, it, vi } from "vitest";
import crypto from "crypto";

import { VAPID, WebPush } from "../src";

afterEach(() => vi.restoreAllMocks());

describe("RFC 8291 section 5 example", () => {
    it("reproduces the published message body byte for byte", () => {
        const wp = new WebPush({ vapid: { subject: "mailto:test@example.com", ...VAPID.GenerateKeys() } });

        // Pin the two random inputs (sender key pair and salt) to the published values.
        const sender = crypto.createECDH("prime256v1");
        sender.setPrivateKey(Buffer.from("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw", "base64url"));
        vi.spyOn(sender, "generateKeys").mockImplementation(() => sender.getPublicKey());
        vi.spyOn(crypto, "createECDH").mockReturnValue(sender);
        vi.spyOn(crypto, "randomBytes").mockImplementation(() => Buffer.from("DGv6ra1nlYgDCS1FRnbzlw", "base64url"));

        const { init } = wp.generateRequest(
            {
                endpoint: "https://push.example.net/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV",
                keys: {
                    p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
                    auth: "BTBZMqHH6r4Tts7J_aSIgg",
                },
            },
            "When I grow up, I want to be a watermelon",
            { TTL: 10 }
        );

        expect(Buffer.from(init.body as Uint8Array).toString("base64url")).toBe(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml" +
                "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
                "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
        // The RFC example prints "Content-Length: 145", but its own body is 86 + 41 + 1 + 16 = 144 octets.
        expect(init.headers?.["Content-Length"]).toBe("144");
    });
});
