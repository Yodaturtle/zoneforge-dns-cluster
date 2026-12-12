// Short notifications.
//
// They do not move the content and disappear on their own. Errors stay
// longer than confirmations, because they must be readable.

export type ToastTone = "ok" | "warn" | "error";

export interface Toast {
  id: number;
  tone: ToastTone;
  text: string;
}

let nextId = 1;

class ToastStore {
  items = $state<Toast[]>([]);

  push(text: string, tone: ToastTone = "ok"): void {
    if (!text) return;

    const toast: Toast = { id: nextId++, tone, text };
    this.items = [...this.items, toast];

    const lifetime = tone === "error" ? 9000 : 4500;
    setTimeout(() => this.dismiss(toast.id), lifetime);
  }

  ok(text: string): void { this.push(text, "ok"); }
  warn(text: string): void { this.push(text, "warn"); }
  error(text: string): void { this.push(text, "error"); }

  dismiss(id: number): void {
    this.items = this.items.filter((item) => item.id !== id);
  }
}

export const toasts = new ToastStore();
