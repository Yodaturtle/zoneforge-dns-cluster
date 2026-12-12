import { describe, expect, it } from "vitest";
import { fromBase64Url, toBase64Url } from "$lib/encoding/base64url";
import {
  assertionBody, isCancellation, lastLoginMethod, rememberLoginMethod,
  requestOptions, shouldPromptForPasskey, type PromptSituation,
} from "$features/auth/passkey-login";

const open: PromptSituation = {
  enabled: true, supported: true, localForm: true,
  forwarding: false, signedOut: false, ssoError: false, lastMethod: null,
};

describe("shouldPromptForPasskey", () => {
  it("asks in an unknown browser when the setting is on", () => {
    expect(shouldPromptForPasskey(open)).toBe(true);
  });

  it("asks when the last sign-in used a passkey", () => {
    expect(shouldPromptForPasskey({ ...open, lastMethod: "passkey" })).toBe(true);
  });

  it("does not ask without the setting", () => {
    expect(shouldPromptForPasskey({ ...open, enabled: false })).toBe(false);
    expect(shouldPromptForPasskey({ ...open, enabled: false, lastMethod: "passkey" })).toBe(false);
  });

  it("does not ask when the last sign-in used another method", () => {
    expect(shouldPromptForPasskey({ ...open, lastMethod: "password" })).toBe(false);
    expect(shouldPromptForPasskey({ ...open, lastMethod: "sso" })).toBe(false);
  });

  it("does not ask after signing out", () => {
    expect(shouldPromptForPasskey({ ...open, signedOut: true })).toBe(false);
    expect(shouldPromptForPasskey({ ...open, signedOut: true, lastMethod: "passkey" })).toBe(false);
  });

  it("does not ask next to an error message of single sign-on", () => {
    expect(shouldPromptForPasskey({ ...open, ssoError: true })).toBe(false);
  });

  it("does not ask when the local form is not visible or a redirect happens", () => {
    expect(shouldPromptForPasskey({ ...open, localForm: false })).toBe(false);
    expect(shouldPromptForPasskey({ ...open, forwarding: true })).toBe(false);
  });

  it("does not ask in a browser without passkeys", () => {
    expect(shouldPromptForPasskey({ ...open, supported: false })).toBe(false);
  });
});

describe("remembered sign-in method", () => {
  function memory(initial: Record<string, string> = {}) {
    const data = { ...initial };
    return {
      data,
      getItem: (key: string) => data[key] ?? null,
      setItem: (key: string, value: string) => { data[key] = value; },
    };
  }

  it("is unknown at first", () => {
    expect(lastLoginMethod(memory())).toBeNull();
    expect(lastLoginMethod(null)).toBeNull();
  });

  it("remembers the last method", () => {
    const store = memory();
    rememberLoginMethod("password", store);
    expect(lastLoginMethod(store)).toBe("password");
    rememberLoginMethod("passkey", store);
    expect(lastLoginMethod(store)).toBe("passkey");
    rememberLoginMethod("sso", store);
    expect(lastLoginMethod(store)).toBe("sso");
  });

  it("does not accept foreign values", () => {
    expect(lastLoginMethod(memory({ "zoneforge.login.method": "something" }))).toBeNull();
    expect(lastLoginMethod(memory({ "zoneforge.login.method": "" }))).toBeNull();
  });

  it("survives a blocked storage", () => {
    const locked = {
      getItem: () => { throw new Error("blocked"); },
      setItem: () => { throw new Error("blocked"); },
    };
    expect(lastLoginMethod(locked)).toBeNull();
    expect(() => rememberLoginMethod("passkey", locked)).not.toThrow();
  });
});

describe("isCancellation", () => {
  it("recognises cancellation by person and page", () => {
    expect(isCancellation({ name: "NotAllowedError" })).toBe(true);
    expect(isCancellation({ name: "AbortError" })).toBe(true);
  });

  it("treats other errors as errors", () => {
    expect(isCancellation(new Error("rejected"))).toBe(false);
    expect(isCancellation({ name: "SecurityError" })).toBe(false);
    expect(isCancellation(null)).toBe(false);
    expect(isCancellation(undefined)).toBe(false);
  });
});

describe("encoding", () => {
  const bytes = (buffer: ArrayBuffer) => Array.from(new Uint8Array(buffer));

  it("reads base64url without padding", () => {
    expect(bytes(fromBase64Url("-_8"))).toEqual([251, 255]);
    expect(bytes(fromBase64Url("AQID"))).toEqual([1, 2, 3]);
    expect(bytes(fromBase64Url(""))).toEqual([]);
  });

  it("writes base64url without padding", () => {
    expect(toBase64Url(new Uint8Array([251, 255]).buffer)).toBe("-_8");
    expect(toBase64Url(new Uint8Array([1, 2, 3, 4]).buffer)).toBe("AQIDBA");
  });

  it("is reversible", () => {
    const original = Uint8Array.from({ length: 67 }, (_, index) => (index * 37) % 256);
    expect(bytes(fromBase64Url(toBase64Url(original.buffer)))).toEqual(Array.from(original));
  });
});

describe("requestOptions", () => {
  it("unwraps the answer of the server and converts challenge and identifiers", () => {
    const answer = { publicKey: { challenge: "AQID", rpId: "zoneforge.example.org", allowCredentials: [{ type: "public-key", id: "BAU" }] } };
    const options = requestOptions(answer);

    expect(Array.from(new Uint8Array(options.challenge as ArrayBuffer))).toEqual([1, 2, 3]);
    expect(options.rpId).toBe("zoneforge.example.org");
    expect(Array.from(new Uint8Array(options.allowCredentials![0].id as ArrayBuffer))).toEqual([4, 5]);
    // The response itself stays as it was.
    expect(answer.publicKey.challenge).toBe("AQID");
    expect(answer.publicKey.allowCredentials[0].id).toBe("BAU");
  });

  it("works without a list of allowed passkeys", () => {
    const options = requestOptions({ publicKey: { challenge: "AQID" } });
    expect(options.allowCredentials).toEqual([]);
  });

  it("accepts the options without an envelope as well", () => {
    const options = requestOptions({ challenge: "AQID" });
    expect(Array.from(new Uint8Array(options.challenge as ArrayBuffer))).toEqual([1, 2, 3]);
  });
});

describe("assertionBody", () => {
  const buffer = (...values: number[]) => new Uint8Array(values).buffer;

  it("encodes the answer of the authenticator", () => {
    const body = assertionBody({
      id: "identifier", rawId: buffer(1, 2, 3), type: "public-key",
      response: {
        authenticatorData: buffer(4), clientDataJSON: buffer(5), signature: buffer(6), userHandle: buffer(7),
      },
    } as unknown as PublicKeyCredential);

    expect(body).toEqual({
      id: "identifier", rawId: "AQID", type: "public-key",
      response: { authenticatorData: "BA", clientDataJSON: "BQ", signature: "Bg", userHandle: "Bw" },
    });
  });

  it("leaves a missing user identifier empty", () => {
    const body = assertionBody({
      id: "identifier", rawId: buffer(1), type: "public-key",
      response: { authenticatorData: buffer(4), clientDataJSON: buffer(5), signature: buffer(6), userHandle: null },
    } as unknown as PublicKeyCredential);
    expect((body.response as { userHandle: unknown }).userHandle).toBeNull();
  });
});
