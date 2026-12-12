<script lang="ts">
  import { t } from "$lib/i18n";
  import Modal from "$lib/components/Modal.svelte";
  import { ssoErrorMessage } from "$features/auth/sso";
  import { kindName, kindPluralName, loginOutcome, type LoginTestResult, type ProviderType } from "./sso-admin";

  interface Props {
    open: boolean;
    result: LoginTestResult | null;
    provider: ProviderType;
  }

  let { open = $bindable(), result, provider }: Props = $props();

  function show(value: unknown): string {
    return typeof value === "string" ? value : JSON.stringify(value);
  }

  let claims = $derived(result ? Object.entries(result.claims).sort(([a], [b]) => a.localeCompare(b)) : []);
</script>

<Modal title={t("sso.test.start")} bind:open wide cancelLabel={t("common.action.close")} oncancel={() => (open = false)}>
  {#if result}
    <div class="test" data-testid="sso-login-test-result">
      {#if !result.ok}
        <p class="message error">{ssoErrorMessage(result.error ?? "", "")}</p>
      {:else}
        <dl class="detail-list">
          <div><dt>{t("common.field.result")}</dt><dd class:rejected={result.outcome === "reject"} data-testid="sso-login-test-outcome">{loginOutcome(result)}</dd></div>
          <div><dt>{t("users.field.username")}</dt><dd>{result.username || "–"}</dd></div>
          <div><dt>{t("common.field.name")}</dt><dd>{result.display_name || "–"}</dd></div>
          <div><dt>{t("common.field.email")}</dt><dd>{result.email || "–"}{result.email && !result.email_verified ? t("sso.test.unverified_suffix") : ""}</dd></div>
          <div><dt>{t("sso.test.subject")}</dt><dd class="mono">{result.subject}</dd></div>
        </dl>

        <div class="test-block">
          <div class="setting-label">{t("sso.test.matching_assignments")}</div>
          {#if result.assignments.length}
            <ul class="test-list">
              {#each result.assignments as assignment (assignment.kind + assignment.value + assignment.group)}
                <li><span class="badge plain">{kindName(assignment.kind, provider)}</span> <span class="mono">{assignment.value}</span> → {assignment.group}</li>
              {/each}
            </ul>
          {:else}
            <span class="muted">{t("common.state.none")}</span>
          {/if}
        </div>

        <div class="test-block">
          <div class="setting-label">{t("users.field.permissions")}</div>
          {#if result.memberships.length}
            <ul class="test-list">
              {#each result.memberships as group (group.id)}
                <li>
                  {group.name}
                  <span class="muted">
                    {[group.system_admin ? t("nav.system_administration") : "", group.global_zone_access ? t("sso.access.all_zones") : "",
                      group.zones ? t("sso.test.zones_count", { count: group.zones }) : ""].filter(Boolean).join(" · ")}
                  </span>
                </li>
              {/each}
            </ul>
          {:else}
            <span class="muted">{t("common.state.none")}</span>
          {/if}
        </div>

        <div class="test-block">
          <div class="setting-label">{t("sso.test.groups_and_roles")}</div>
          <dl class="detail-list">
            <div><dt>{t("users.field.groups")}</dt><dd class="mono wrap">{result.groups.join(", ") || "–"}</dd></div>
            {#if provider !== "entra"}
              <div><dt>{kindPluralName("role", provider)}</dt><dd class="mono wrap">{result.roles.join(", ") || "–"}</dd></div>
            {/if}
            <div><dt>{kindPluralName("client_role", provider)}</dt><dd class="mono wrap">{result.client_roles.join(", ") || "–"}</dd></div>
          </dl>
        </div>

        <div class="test-block">
          <div class="setting-label">{t("sso.test.claims")}</div>
          <dl class="detail-list claims">
            {#each claims as [name, value] (name)}
              <div><dt class="mono">{name}</dt><dd class="mono wrap">{show(value)}</dd></div>
            {/each}
          </dl>
        </div>
      {/if}
    </div>
  {/if}
</Modal>

<style>
  .test { display: grid; gap: 1.1rem; }
  .test-block { display: grid; gap: .4rem; }
  .test-list { margin: 0; padding: 0; list-style: none; display: grid; gap: .3rem; font-size: 13px; }
  .wrap { overflow-wrap: anywhere; white-space: normal; }
  .rejected { color: var(--critical); font-weight: 600; }
  .claims { max-height: 16rem; overflow: auto; font-size: 12px; }
</style>
