// Central API layer.
//
// All calls go through here. It is the only place that knows the CSRF token,
// the error format and session expiry - pages should not have to deal with
// them.

import { language, t } from "$lib/i18n";
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;
  readonly payload: unknown;
  /** Set for internal server errors; the same ID is in the server log. */
  readonly errorId: string;

  constructor(status: number, code: string, message: string, requestId: string, payload: unknown, errorId = "") {
    super(errorId ? `${message} ${t("api.error.error_id", { id: errorId })}` : message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.payload = payload;
    this.errorId = errorId;
  }

  /** Session expired or never existed. */
  get unauthenticated(): boolean {
    return this.status === 401;
  }

  /**
   * The operation requires a renewed confirmation.
   *
   * The interface recognises this by the code and asks; it does not need to
   * know which operations are protected.
   */
  get needsStepUp(): boolean {
    return this.status === 403 && this.code === "step_up_required";
  }
}

let csrfToken = "";

let sessionExpiredHandler: (() => void) | null = null;

export function setSessionExpiredHandler(handler: (() => void) | null): void {
  sessionExpiredHandler = handler;
}

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface RequestOptions {
  timeoutMs?: number;
  /** Optional caller-owned cancellation, for example when a detail page is left. */
  signal?: AbortSignal;
}

async function request<T>(method: Method, path: string, body?: unknown, options?: RequestOptions): Promise<T> {
  // The server answers in the language the interface is shown in.
  const headers: Record<string, string> = { "X-Zoneforge-Language": language() };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  // State-changing requests need the CSRF token. For GET it would be
  // meaningless and only add noise.
  if (method !== "GET" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  const controller = options?.timeoutMs || options?.signal ? new AbortController() : undefined;
  let timedOut = false;
  let cancelledByCaller = false;

  const cancelFromCaller = () => {
    cancelledByCaller = true;
    controller?.abort();
  };
  options?.signal?.addEventListener("abort", cancelFromCaller, { once: true });
  if (options?.signal?.aborted) cancelFromCaller();

  const timeout = controller && options?.timeoutMs
    ? window.setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, options.timeoutMs)
    : undefined;

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller?.signal,
    });
  } catch (error) {
    if (timedOut) {
      throw new ApiError(408, "request_timeout",
        t("api.error.timeout"), "", undefined);
    }
    if (cancelledByCaller || options?.signal?.aborted) {
      throw new DOMException("Request cancelled", "AbortError");
    }
    throw error;
  } finally {
    if (timeout !== undefined) window.clearTimeout(timeout);
    options?.signal?.removeEventListener("abort", cancelFromCaller);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  let payload: unknown = undefined;

  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = text;
    }
  }

  if (!response.ok) {
    const error = (payload as { error?: { code?: string; message?: string; request_id?: string; error_id?: string } })?.error;
    const code = error?.code ?? "unknown";

    // Only the backend's explicit session-authentication error expires the UI
    // session. Other HTTP 401 responses (for example a wrong login password or
    // an invalid step-up code) must stay local to the form that caused them.
    if (response.status === 401 && code === "unauthenticated") {
      sessionExpiredHandler?.();
    }

    throw new ApiError(
      response.status,
      code,
      error?.message ?? t("api.error.status", { status: response.status }),
      error?.request_id ?? "",
      payload,
      error?.error_id ?? "",
    );
  }

  return payload as T;
}

export const api = {
  get: <T>(path: string, options?: RequestOptions) => request<T>("GET", path, undefined, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("POST", path, body ?? {}, options),
  put: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("PUT", path, body ?? {}, options),
  patch: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("PATCH", path, body ?? {}, options),
  delete: <T>(path: string, options?: RequestOptions) => request<T>("DELETE", path, undefined, options),
  /** DELETE with a body - for operations that require additional proof. */
  deleteWith: <T>(path: string, body: unknown, options?: RequestOptions) => request<T>("DELETE", path, body, options),
};

/** download opens a server response as a file without parsing it. */
export function download(path: string): void {
  window.location.href = path;
}


/** Confirms the session again. Valid for a few minutes afterwards. */
export function stepUp(password: string, code: string) {
  return api.post<{ stepped_up_for_minutes: number }>("/api/v1/auth/step-up", {
    password,
    code: code || undefined,
  });
}


/**
 * Runs a call and obtains a confirmation if needed.
 *
 * If the server requires step-up, the dialog appears; after confirmation the
 * same call runs again. The caller notices nothing but a delay.
 */
export async function withStepUp<T>(action: () => Promise<T>): Promise<T> {
  try {
    return await action();
  } catch (error) {
    if (!(error instanceof ApiError) || !error.needsStepUp) throw error;

    const { pendingStepUp } = await import("$lib/stores/stepup.store.svelte");

    return new Promise<T>((resolve, reject) => {
      pendingStepUp.request(() => {
        action().then(resolve, reject);
      });
    });
  }
}
