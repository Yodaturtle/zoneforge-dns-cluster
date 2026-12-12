// Router using the History API.
//
// Deliberately no full page change: in an administration interface one jumps
// between zones and nodes twenty times, and reloading everything each time
// would be noticeably slower.

import { matchRoute, type RouteMatch } from "./routes";

class Router {
  current = $state<RouteMatch>({ name: "dashboard", params: {}, adminOnly: false });
  path = $state("/");

  start(): void {
    this.resolve(window.location.pathname);
    window.addEventListener("popstate", () => this.resolve(window.location.pathname));
  }

  go(path: string, options: { replace?: boolean } = {}): void {
    if (window.location.pathname !== path) {
      if (options.replace) {
        window.history.replaceState({}, "", path);
      } else {
        window.history.pushState({}, "", path);
      }
    }
    this.resolve(path);
  }

  private resolve(path: string): void {
    const match = matchRoute(path);

    if (!match) {
      // Unknown address: back to the overview, without leaving a history
      // entry one could fall back into.
      window.history.replaceState({}, "", "/");
      this.path = "/";
      this.current = { name: "dashboard", params: {}, adminOnly: false };
      return;
    }

    this.path = path;
    this.current = match;
    window.scrollTo({ top: 0 });
  }
}

export const router = new Router();

/** link attaches click handling to an anchor without reloading the page. */
export function link(element: HTMLAnchorElement) {
  const handler = (event: MouseEvent) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
    event.preventDefault();
    router.go(element.getAttribute("href") ?? "/");
  };

  element.addEventListener("click", handler);
  return { destroy: () => element.removeEventListener("click", handler) };
}
