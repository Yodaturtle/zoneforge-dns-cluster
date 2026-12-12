// The pending confirmation.
//
// An operation that receives 403 with step_up_required stores its retry
// here. After the confirmation it continues on its own - the caller does not
// repeat anything, and the interface does not need to know which operations
// are protected.

class PendingStepUp {
  open = $state(false);
  private retry: (() => void) | null = null;

  /** Requests a confirmation and remembers what to do afterwards. */
  request(retry: () => void): void {
    this.retry = retry;
    this.open = true;
  }

  confirm(): void {
    const next = this.retry;
    this.retry = null;
    this.open = false;
    next?.();
  }
}

export const pendingStepUp = new PendingStepUp();
