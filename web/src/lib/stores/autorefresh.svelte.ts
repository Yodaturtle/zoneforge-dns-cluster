// Automatic reloading of a view.
//
// Without it, views show a snapshot from the page load: someone looking at
// the state after a record change kept seeing "out of sync" long after the
// transfer had finished.
//
// A .svelte.ts file, because $effect is compiled in it.

import { preferences } from "./preferences.store.svelte";

/**
 * Reloads regularly while the page is visible.
 *
 * Nothing is loaded in a background tab: an application that keeps polling in
 * twenty open tabs loads the nodes without benefit.
 *
 * @param load     What to reload.
 * @param seconds  Different interval in seconds. Without it the user's
 *                 setting applies.
 */
export function autoRefresh(load: () => void, options: AutoRefreshOptions = {}): void {
  $effect(() => {
    // The interval depends on the state, not on a fixed number: while
    // something is pending one wants to see seconds, not half a minute. When
    // everything is fine, the configured interval is enough.
    const waiting = options.pending?.() ?? false;
    const every = waiting
      ? (options.pendingSeconds ?? 3)
      : (options.seconds ?? preferences.current.refreshSeconds);

    if (!every) return;

    const timer = setInterval(() => {
      if (document.visibilityState === "visible") load();
    }, every * 1000);

    return () => clearInterval(timer);
  });
}

export interface AutoRefreshOptions {
  /** Interval in seconds in the normal case. Without it the user's setting. */
  seconds?: number;
  /** Interval while something is pending. */
  pendingSeconds?: number;
  /**
   * Whether something is pending right now.
   *
   * A function, so it is read again on every state change - the effect then
   * runs again and switches the interval.
   */
  pending?: () => boolean;
}
