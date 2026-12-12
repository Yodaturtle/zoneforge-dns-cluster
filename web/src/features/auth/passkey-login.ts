// Passkey sign-in on the sign-in page: what can be checked without a browser.

import { fromBase64Url, toBase64Url } from "$lib/encoding/base64url";

export type LoginMethod = "passkey" | "password" | "sso";

const METHOD_KEY = "zoneforge.login.method";
const METHODS: readonly string[] = ["passkey", "password", "sso"];

/**
 * How this browser signed in last. Browser storage may be missing or blocked;
 * then nothing is known.
 */
export function lastLoginMethod(storage: Pick<Storage, "getItem"> | null = browserStorage()): LoginMethod | null {
  try {
    const value = storage?.getItem(METHOD_KEY) ?? "";
    return METHODS.includes(value) ? (value as LoginMethod) : null;
  } catch {
    return null;
  }
}

export function rememberLoginMethod(
  method: LoginMethod,
  storage: Pick<Storage, "setItem"> | null = browserStorage(),
): void {
  try {
    storage?.setItem(METHOD_KEY, method);
  } catch {
    // Without storage the page asks next time as in a new browser.
  }
}

function browserStorage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null;
  }
}

export interface PromptSituation {
  /** Setting of the instance. */
  enabled: boolean;
  /** The browser supports passkeys. */
  supported: boolean;
  /** The local sign-in form is visible. */
  localForm: boolean;
  /** The page is redirecting to single sign-on right now. */
  forwarding: boolean;
  /** Signed out deliberately just now. */
  signedOut: boolean;
  /** Return from a failed single sign-on. */
  ssoError: boolean;
  lastMethod: LoginMethod | null;
}

/**
 * Whether the sign-in page asks for a passkey on its own when it opens.
 *
 * Not after signing out - otherwise one tap would sign you in again right
 * after you wanted to leave. Not next to a single sign-on error the dialog
 * would cover. And not in a browser that last signed in with a password or
 * centrally: whoever does not use a passkey should not have to dismiss the
 * dialog on every visit.
 */
export function shouldPromptForPasskey(situation: PromptSituation): boolean {
  if (!situation.enabled || !situation.supported || !situation.localForm) return false;
  if (situation.forwarding || situation.signedOut || situation.ssoError) return false;
  return situation.lastMethod === null || situation.lastMethod === "passkey";
}

/** Cancelled by the person or by the page itself - not an error. */
export function isCancellation(error: unknown): boolean {
  const name = (error as { name?: unknown } | null)?.name;
  return name === "NotAllowedError" || name === "AbortError";
}

/** Server response in the form the browser expects. */
export function requestOptions(answer: unknown): PublicKeyCredentialRequestOptions {
  const wrapped = answer as { publicKey?: Record<string, unknown> };
  const publicKey = { ...(wrapped.publicKey ?? (answer as Record<string, unknown>)) };

  publicKey.challenge = fromBase64Url(publicKey.challenge as string);
  publicKey.allowCredentials = ((publicKey.allowCredentials ?? []) as Record<string, unknown>[])
    .map((credential) => ({ ...credential, id: fromBase64Url(credential.id as string) }));

  return publicKey as unknown as PublicKeyCredentialRequestOptions;
}

/** Authenticator response in the form the server expects. */
export function assertionBody(assertion: PublicKeyCredential): Record<string, unknown> {
  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    id: assertion.id,
    rawId: toBase64Url(assertion.rawId),
    type: assertion.type,
    response: {
      authenticatorData: toBase64Url(response.authenticatorData),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
  };
}
