// Types and texts of the mail settings.

import { t } from "$lib/i18n";
import { connectionStatusLabel, connectionStatusTone } from "$lib/formatting/status";

export type MailMode = "off" | "simulation" | "live";
export type Transport = "smtp" | "m365_app" | "ms_account";
export type AccountType = "organizations" | "consumers" | "common";
export type Route = "graph" | "smtp";
export type ConnectionStatus = "not_configured" | "saved_inactive" | "active" | "active_check_failed";
export type LogStatus = "sent" | "simulated" | "not_sent" | "pending" | "failed" | "checked";

export interface MailSettings {
  mode: MailMode;
  transport: Transport;
  from_email: string;
  from_name: string;
  reply_to: string;
  smtp: {
    host: string; port: number; security: "starttls" | "tls" | "none"; auth: boolean;
    username: string; password_set: boolean; password_from_env: boolean;
  };
  m365: {
    tenant_id: string; client_id: string; secret_set: boolean; secret_from_env: boolean;
    secret_expires_on: string; object_id: string;
  };
  account: {
    account_type: AccountType; client_id: string; secret_set: boolean; secret_from_env: boolean;
    secret_expires_on: string; route: Route; smtp_host: string; connected: boolean; account: string;
    connected_route: string; connected_at: string; token_refreshed_at: string; token_expired: boolean;
  };
  log_retention_days: number;
  last_check: { at: string; ok: boolean; message: string };
  status: ConnectionStatus;
  configured: boolean;
  callback_url: string;
  updated_at: string;
  updated_by: string;
}

export interface CheckStep { step: string; ok: boolean; detail: string }
export interface CheckResult { ok: boolean; steps: CheckStep[]; log_id: string }

export interface MailLogEntry {
  id: string; created_at: string; updated_at: string; kind: "message" | "check" | "test";
  trigger: string; actor_user_id: string; actor_name: string;
  from_email: string; from_name: string; to: string[]; cc: string[]; bcc: string[];
  reply_to: string; subject: string; message_id: string; transport: Transport | "";
  mode: MailMode | ""; status: LogStatus; attempts: number; response: string; attachments: string[];
}

export function modeLabel(mode: MailMode | ""): string {
  switch (mode) {
    case "live": return t("mail.mode.live");
    case "simulation": return t("mail.mode.simulation");
    default: return t("mail.mode.off");
  }
}

export const statusLabel = connectionStatusLabel;
export const statusTone = connectionStatusTone;

export function transportLabel(transport: Transport | ""): string {
  switch (transport) {
    case "m365_app": return t("mail.transport.m365_app");
    case "ms_account": return t("mail.transport.ms_account");
    case "smtp": return t("mail.transport.smtp");
    default: return "–";
  }
}

export function logStatusLabel(status: LogStatus): string {
  switch (status) {
    case "sent": return t("mail.log.status.sent");
    case "simulated": return t("mail.log.status.simulated");
    case "not_sent": return t("mail.log.status.not_sent");
    case "pending": return t("mail.log.status.pending");
    case "checked": return t("mail.log.status.checked");
    default: return t("mail.log.status.failed");
  }
}

export function logStatusTone(status: LogStatus): "ok" | "warn" | "critical" | "neutral" {
  switch (status) {
    case "sent": case "checked": return "ok";
    case "pending": case "simulated": return "warn";
    case "failed": return "critical";
    default: return "neutral";
  }
}

export function logKindLabel(kind: MailLogEntry["kind"]): string {
  switch (kind) {
    case "check": return t("mail.log.kind.check");
    case "test": return t("mail.log.kind.test");
    default: return t("mail.log.kind.message");
  }
}

/** Readable name of a trigger key; unknown keys are shown as they are. */
export function triggerLabel(trigger: string): string {
  switch (trigger) {
    case "auth.password_reset": return t("mail.trigger.password_reset");
    case "mail.test": return t("mail.trigger.test");
    case "mail.check": return t("mail.trigger.check");
    case "notification.test": return t("mail.trigger.notification_test");
    default:
      if (trigger.startsWith("notification.")) return t("mail.trigger.notification", { event: trigger.slice("notification.".length) });
      return trigger || "–";
  }
}

export function checkStepLabel(step: string): string {
  switch (step) {
    case "complete": return t("mail.check.complete");
    case "secret": return t("mail.check.secret");
    case "smtp_session": return t("mail.check.smtp_session");
    case "token": return t("mail.check.token");
    case "account": return t("mail.check.account");
    case "route": return t("mail.check.route");
    default: return t("mail.check.settings");
  }
}

/** Names of fields reported missing by the check. */
export function missingFieldLabel(code: string): string {
  switch (code) {
    case "from_email": return t("mail.field.from_email");
    case "from_email_invalid": return t("mail.missing.from_email_invalid");
    case "reply_to_invalid": return t("mail.missing.reply_to_invalid");
    case "smtp_host": return t("mail.field.smtp_host");
    case "smtp_username": return t("mail.field.username");
    case "smtp_password": return t("mail.field.password");
    case "smtp_auth_without_encryption": return t("mail.missing.auth_without_encryption");
    case "m365_tenant_id": return t("mail.field.tenant_id");
    case "m365_client_id": case "account_client_id": return t("mail.field.client_id");
    case "m365_client_secret": case "account_client_secret": return t("mail.field.client_secret");
    case "account_connection": return t("mail.missing.account_connection");
    default: return code;
  }
}

export function checkDetail(step: CheckStep): string {
  if (step.step !== "complete" || !step.detail) return step.detail;
  return step.detail.split(", ").map(missingFieldLabel).join(", ");
}

export interface SetupItem { label: string; value?: string; text?: string }
export interface SetupGroup { title: string; items: SetupItem[] }

function accountTypeLabel(type: AccountType): string {
  switch (type) {
    case "consumers": return t("mail.account_type.consumers");
    case "common": return t("mail.account_type.common");
    default: return t("mail.account_type.organizations");
  }
}

/** Steps at Microsoft for the chosen transport, with the values filled in. */
export function setupGroups(settings: MailSettings, form: { from: string; clientId: string; objectId: string; route: Route; accountType: AccountType }, appName: string): SetupGroup[] {
  if (settings.transport === "m365_app") {
    const clientId = form.clientId || t("mail.setup.placeholder.client_id");
    const objectId = form.objectId || t("mail.setup.placeholder.object_id");
    const sender = form.from || t("mail.setup.placeholder.sender");
    const scope = t("mail.setup.m365.scope_name", { name: appName });
    return [
      {
        title: t("mail.setup.m365.registration"),
        items: [
          { label: t("mail.setup.account_types"), text: t("mail.setup.m365.single_tenant") },
          { label: t("mail.field.client_secret"), text: t("mail.setup.create_secret") },
          { label: t("mail.setup.m365.graph_permission"), text: t("mail.setup.m365.no_mail_send") },
        ],
      },
      {
        title: t("mail.setup.m365.exchange"),
        items: [
          { label: "Connect-ExchangeOnline", value: "Connect-ExchangeOnline" },
          { label: "New-ServicePrincipal", value: `New-ServicePrincipal -AppId ${clientId} -ObjectId ${objectId} -DisplayName "${appName}"` },
          { label: "New-ManagementScope", value: `New-ManagementScope -Name "${scope}" -RecipientRestrictionFilter "PrimarySmtpAddress -eq '${sender}'"` },
          { label: "New-ManagementRoleAssignment", value: `New-ManagementRoleAssignment -App ${objectId} -Role "Application Mail.Send" -CustomResourceScope "${scope}"` },
          { label: "Test-ServicePrincipalAuthorization", value: `Test-ServicePrincipalAuthorization -Identity "${appName}" -Resource ${sender}` },
        ],
      },
      {
        title: t("mail.setup.notes"),
        items: [
          { label: t("mail.field.object_id"), text: t("mail.setup.m365.object_id_source") },
          { label: t("mail.setup.m365.delay"), text: t("mail.setup.m365.delay_value") },
        ],
      },
    ];
  }
  if (settings.transport === "ms_account") {
    const permissions = form.route === "smtp"
      ? "Office 365 Exchange Online: SMTP.Send · offline_access · openid · email"
      : "Microsoft Graph: Mail.Send · offline_access · User.Read";
    const items: SetupItem[] = [
      { label: t("mail.setup.account_types"), text: accountTypeLabel(form.accountType) },
      { label: t("mail.setup.platform"), text: t("mail.setup.platform_web") },
      { label: t("mail.setup.redirect_uri"), value: settings.callback_url },
      { label: t("mail.field.client_secret"), text: t("mail.setup.create_secret") },
      { label: t("mail.setup.delegated_permissions"), text: permissions },
    ];
    if (form.accountType !== "consumers") items.push({ label: t("mail.setup.consent"), text: t("mail.setup.consent_value") });
    if (form.route === "smtp") items.push({ label: t("mail.setup.smtp_auth"), text: t("mail.setup.smtp_auth_value") });
    return [{ title: t("mail.setup.account.registration"), items }];
  }
  return [];
}
