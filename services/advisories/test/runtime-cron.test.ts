import { expect, test } from "bun:test";
import { object } from "../src/domain";
import { mintRuntimeRefreshToken, runtimeRefreshBatch } from "../src/runtime-cron";

const NOW = new Date("2026-11-30T14:02:00Z");

test("checks every GitHub source within fifteen minutes of its previous scheduled refresh", () => {
    const slots = [0, 5, 10].map(minutes => runtimeRefreshBatch(NOW.getTime() + minutes * 60_000));
    expect(slots.flat().sort()).toEqual(["bun", "deno", "erlang", "java", "php", "python", "ruby", "rust", "swift", "zig"]);
    expect(runtimeRefreshBatch(NOW.getTime() + 15 * 60_000)).toEqual(runtimeRefreshBatch(NOW.getTime()));
});

test("exchanges a locally signed short-lived JWT only for the configured installation", async () => {
    const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]) };

    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);

    if (!("privateKey" in keys)) throw new Error("expected an RSA key pair");

    const bytes = await crypto.subtle.exportKey("pkcs8", keys.privateKey);

    if (!(bytes instanceof ArrayBuffer)) throw new Error("expected PKCS#8 bytes");

    const keyLabel = "PRIVATE KEY";

    const pem = `-----BEGIN ${keyLabel}-----\n${btoa(String.fromCharCode(...new Uint8Array(bytes)))}\n-----END ${keyLabel}-----`;
    const token = "ghs_abcdefghijklmnopqrstuvwxyz";

    const outcome = await mintRuntimeRefreshToken("Iv1.AppClientId", "1234", pem, NOW, async (url, init) => {
        expect(url).toBe("https://api.github.com/app/installations/1234/access_tokens");
        expect(init?.method).toBe("POST");
        expect(init?.redirect).toBe("manual");
        expect(init?.body).toBe(JSON.stringify({ permissions: { contents: "read" } }));
        const headers = new Headers(init?.headers);

        expect(headers.get("user-agent")).toBe("OMG-Advisory-Intake");
        expect(headers.get("content-type")).toBe("application/json");
        const bearer = headers.get("authorization")?.slice(7);
        const [header, claims, signature] = bearer?.split(".") ?? [];

        if (!header || !claims || !signature) throw new Error("expected signed JWT");
        expect(JSON.parse(atob(header))).toEqual({ alg: "RS256", typ: "JWT" });
        const expected = Math.floor(NOW.getTime() / 1000);
        expect(object(JSON.parse(atob(claims.replaceAll("-", "+").replaceAll("_", "/"))))).toEqual({
            iss: "Iv1.AppClientId", iat: expected - 60, exp: expected + 300,
        });
        const signed = Uint8Array.from(atob(signature.replaceAll("-", "+").replaceAll("_", "/")), char => char.charCodeAt(0));
        expect(await crypto.subtle.verify(algorithm.name, keys.publicKey, signed,
            new TextEncoder().encode(`${header}.${claims}`))).toBe(true);

        return Response.json({ token, expires_at: "2026-11-30T15:00:00Z" }, { status: 201 });
    });

    expect(outcome).toBe(token);
});

test("rejects malformed installation configuration without network access", async () => {
    let requests = 0;
    await expect(mintRuntimeRefreshToken("App", "123/other", "not a private key", NOW, async () => {
        requests++;

        return Response.json({});
    })).rejects.toThrow("invalid GitHub App configuration");
    expect(requests).toBe(0);
});
