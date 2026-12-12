// Operating mode of the mail module, for the notice in the administration
// area and for dialogs of actions that send mail.

import { api } from "$lib/api/client";

export type MailMode = "off" | "simulation" | "live";

class MailModeStore {
  mode = $state<MailMode | "">("");

  async refresh(): Promise<void> {
    try {
      const result = await api.get<{ mode: MailMode }>("/api/v1/mail/mode");
      this.mode = result.mode;
    } catch {
      this.mode = "";
    }
  }

  set(mode: MailMode): void {
    this.mode = mode;
  }
}

export const mailMode = new MailModeStore();
