// Profile switch in the single sign-on form.
//
// Switching from Keycloak to Entra kept the Keycloak role claims, because the
// form sends all fields when saving.

import { describe, expect, it } from "vitest";
import { switchProfile, type SsoConfig } from "$features/settings/sso/sso-admin";

function config(partial: Partial<SsoConfig>): SsoConfig {
  return {
    provider: "keycloak",
    roles_claim: "realm_access.roles",
    client_roles_claim: "resource_access.{client}.roles",
    ...partial,
  } as SsoConfig;
}

describe("switchProfile", () => {
  it("moves unchanged role claims to the new profile", () => {
    const c = config({});
    switchProfile(c, "entra");
    expect(c.provider).toBe("entra");
    expect(c.roles_claim).toBe("");
    expect(c.client_roles_claim).toBe("roles");
    switchProfile(c, "keycloak");
    expect(c.roles_claim).toBe("realm_access.roles");
    expect(c.client_roles_claim).toBe("resource_access.{client}.roles");
  });

  it("leaves claims entered by hand untouched", () => {
    const c = config({ roles_claim: "app_roles" });
    switchProfile(c, "generic");
    expect(c.roles_claim).toBe("app_roles");
    expect(c.client_roles_claim).toBe("");
  });
});
