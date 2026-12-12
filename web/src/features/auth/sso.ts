// Single sign-on: addresses and messages in one place.

import { t } from "$lib/i18n";
export const SSO_START = "/auth/oidc/login";
export const SSO_STEP_UP = "/auth/oidc/login?purpose=step_up";
export const SSO_TEST = "/auth/oidc/login?purpose=test";
export const LOCAL_LOGIN = "/login?local=1";

/** Message for an error code the server appended to the address. */
export function ssoErrorMessage(code: string, provider: string): string {
  const name = provider || t("sso.the_provider");
  switch (code) {
    case "sso_not_permitted":
      return t("sso.error.no_access");
    case "sso_account_disabled":
      return t("sso.error.account_disabled");
    case "sso_account_conflict":
      return t("sso.error.ambiguous");
    case "sso_provider_denied":
      return t("sso.error.cancelled");
    case "sso_unreachable":
      return t("sso.remote_unreachable", { name });
    case "sso_state_invalid":
      return t("sso.error.expired");
    case "sso_disabled":
      return t("sso.error.not_configured");
    case "sso_step_up_mismatch":
      return t("sso.error.other_account");
    case "sso_step_up_stale":
      return t("sso.error.not_confirmed");
    default:
      return t("auth.error.sign_in_failed");
  }
}
