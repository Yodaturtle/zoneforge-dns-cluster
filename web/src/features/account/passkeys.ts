import { t } from "$lib/i18n";
import { api } from "$lib/api/client";
import { fromBase64Url, toBase64Url } from "$lib/encoding/base64url";

export function passkeySupportProblem(): string | null {
  if (typeof window === "undefined") return t("auth.passkey.unavailable_env");
  if (!window.isSecureContext) {
    return t("auth.passkey.https_required");
  }
  if (typeof window.PublicKeyCredential === "undefined" || !navigator.credentials?.create || !navigator.credentials?.get) {
    return t("auth.passkey.webauthn_missing");
  }
  return null;
}

export function passkeysSupported(): boolean {
  return passkeySupportProblem() === null;
}

function describeWebAuthnError(error: unknown): Error {
  if (!(error instanceof DOMException)) {
    return error instanceof Error ? error : new Error(t("auth.passkey.create_failed"));
  }

  switch (error.name) {
    case "NotAllowedError":
      return new Error(t("auth.passkey.not_allowed"));
    case "InvalidStateError":
      return new Error(t("auth.passkey.already_registered"));
    case "SecurityError":
      return new Error(t("auth.passkey.domain_rejected"));
    case "NotSupportedError":
      return new Error(t("auth.passkey.unsupported_config"));
    case "AbortError":
      return new Error(t("auth.passkey.aborted"));
    default:
      return new Error(`${error.name}: ${error.message || t("auth.passkey.create_failed")}`);
  }
}

export async function registerPasskey(name: string): Promise<void> {
  const problem = passkeySupportProblem();
  if (problem) throw new Error(problem);

  const options = await api.post<Record<string, unknown>>("/api/v1/account/passkeys/begin");
  const publicKey = (options.publicKey ?? options) as Record<string, unknown>;

  publicKey.challenge = fromBase64Url(publicKey.challenge as string);
  const user = publicKey.user as { id: unknown };
  user.id = fromBase64Url(user.id as string);

  for (const credential of (publicKey.excludeCredentials ?? []) as { id: unknown }[]) {
    credential.id = fromBase64Url(credential.id as string);
  }

  let created: PublicKeyCredential | null;
  try {
    created = (await navigator.credentials.create({
      publicKey: publicKey as unknown as PublicKeyCredentialCreationOptions,
    })) as PublicKeyCredential | null;
  } catch (error) {
    throw describeWebAuthnError(error);
  }

  if (!created) throw new Error(t("auth.passkey.none_created"));
  const response = created.response as AuthenticatorAttestationResponse;

  await api.post(`/api/v1/account/passkeys/finish?name=${encodeURIComponent(name || t("terms.passkey"))}`, {
    id: created.id,
    rawId: toBase64Url(created.rawId),
    type: created.type,
    authenticatorAttachment: created.authenticatorAttachment ?? undefined,
    clientExtensionResults: created.getClientExtensionResults(),
    response: {
      attestationObject: toBase64Url(response.attestationObject),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      transports: response.getTransports?.() ?? undefined,
    },
  });
}


export async function stepUpWithPasskey(): Promise<void> {
  const problem = passkeySupportProblem();
  if (problem) throw new Error(problem);

  const options = await api.post<Record<string, unknown>>("/api/v1/auth/step-up/passkey/begin");
  const publicKey = (options.publicKey ?? options) as Record<string, unknown>;
  publicKey.challenge = fromBase64Url(publicKey.challenge as string);

  for (const credential of (publicKey.allowCredentials ?? []) as { id: unknown }[]) {
    credential.id = fromBase64Url(credential.id as string);
  }

  let assertion: PublicKeyCredential | null;
  try {
    assertion = (await navigator.credentials.get({
      publicKey: publicKey as unknown as PublicKeyCredentialRequestOptions,
    })) as PublicKeyCredential | null;
  } catch (error) {
    throw describeWebAuthnError(error);
  }

  if (!assertion) throw new Error(t("auth.passkey.none_selected"));
  const response = assertion.response as AuthenticatorAssertionResponse;

  await api.post("/api/v1/auth/step-up/passkey/finish", {
    id: assertion.id,
    rawId: toBase64Url(assertion.rawId),
    type: assertion.type,
    authenticatorAttachment: assertion.authenticatorAttachment ?? undefined,
    clientExtensionResults: assertion.getClientExtensionResults(),
    response: {
      authenticatorData: toBase64Url(response.authenticatorData),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
  });
}
