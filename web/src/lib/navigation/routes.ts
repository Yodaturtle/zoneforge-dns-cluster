// Addresses of the application.
//
// One address per view. Every view must be bookmarkable and shareable; the
// back button must work.

export interface RouteMatch {
  name: string;
  params: Record<string, string>;
  adminOnly?: boolean;
}

interface RouteDefinition {
  name: string;
  pattern: RegExp;
  keys: string[];
  /** Reachable for administrators only. */
  adminOnly?: boolean;
}

const ULID = "[0-9A-HJKMNP-TV-Z]{26}";
const RESOURCE_ID = `(?:${ULID}|rf_[A-Za-z0-9_-]+)`;

export const routes: RouteDefinition[] = [
  { name: "dashboard", pattern: /^\/$/, keys: [] },
  { name: "dashboard", pattern: /^\/dashboard$/, keys: [] },
  { name: "password-reset", pattern: /^\/reset-password$/, keys: [] },
  // Endpoint of the window in which a confirmation through single sign-on
  // runs.
  { name: "sso-confirmed", pattern: /^\/sso\/confirmed$/, keys: [] },
  // The sign-in page under fixed addresses: with ?local=1 the local form, and
  // the page after signing out that does not redirect again.
  { name: "login", pattern: /^\/login$/, keys: [] },
  { name: "logged-out", pattern: /^\/logged-out$/, keys: [] },

  { name: "zones", pattern: /^\/zones$/, keys: [] },
  { name: "record-search", pattern: /^\/zones\/records$/, keys: [] },
  { name: "templates", pattern: /^\/zones\/templates$/, keys: [], adminOnly: true },
  {
    name: "zone-record",
    pattern: new RegExp(`^/zones/(${RESOURCE_ID})/records/edit/([^/]+)/([^/]+)$`),
    keys: ["id", "record", "type"],
  },
  { name: "zone", pattern: new RegExp(`^/zones/(${RESOURCE_ID})$`), keys: ["id"] },
  {
    name: "zone",
    pattern: new RegExp(`^/zones/(${RESOURCE_ID})/(records|registration|topology|dnssec|delegation|history)$`),
    keys: ["id", "tab"],
  },

  { name: "infrastructure", pattern: /^\/infrastructure$/, keys: [], adminOnly: true },
  { name: "infrastructure", pattern: /^\/infrastructure\/(nodes|clusters|certificates)$/, keys: ["tab"], adminOnly: true },
  { name: "node", pattern: new RegExp(`^/infrastructure/nodes/(${ULID})$`), keys: ["id"], adminOnly: true },
  { name: "cluster", pattern: new RegExp(`^/infrastructure/clusters/(${ULID})$`), keys: ["id"], adminOnly: true },

  { name: "logs", pattern: /^\/logs$/, keys: [], adminOnly: true },
  { name: "logs", pattern: /^\/logs\/(events|activities|audit|logins|runtime)$/, keys: ["tab"], adminOnly: true },

  { name: "users", pattern: /^\/users$/, keys: [], adminOnly: true },
  { name: "users", pattern: /^\/users\/(accounts|groups)$/, keys: ["tab"], adminOnly: true },

  { name: "notifications", pattern: /^\/notifications$/, keys: [], adminOnly: true },
  { name: "connections", pattern: /^\/connections$/, keys: [], adminOnly: true },
  { name: "connections", pattern: /^\/connections\/(overview|incoming|outgoing|acme)$/, keys: ["tab"], adminOnly: true },
  // Backwards-compatible route for older bookmarks.
  { name: "connections", pattern: /^\/federation$/, keys: [], adminOnly: true },
  { name: "settings", pattern: /^\/settings$/, keys: [], adminOnly: true },
  { name: "settings", pattern: /^\/settings\/(general|retention|sign-in|mail|privacy)$/, keys: ["tab"], adminOnly: true },


  { name: "account", pattern: /^\/account$/, keys: [] },
];

export function matchRoute(path: string): RouteMatch | null {
  for (const route of routes) {
    const match = path.match(route.pattern);
    if (!match) continue;

    const params: Record<string, string> = {};
    route.keys.forEach((key, index) => {
      params[key] = decodeURIComponent(match[index + 1] ?? "");
    });

    return { name: route.name, params, adminOnly: route.adminOnly ?? false };
  }
  return null;
}
