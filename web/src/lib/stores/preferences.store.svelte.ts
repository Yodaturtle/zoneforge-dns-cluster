// Display preferences.
//
// Device-specific and therefore stored locally in the browser. They may be
// lost without anything breaking.

export type Theme = "dark" | "light" | "system";
export type Density = "comfortable" | "compact";
interface Preferences {
  theme: Theme;
  density: Density;
  refreshSeconds: number;
  /** Language chosen on the sign-in pages of this browser; empty follows the installation. */
  language: string;
  /** Language the interface was last shown in, so the next start begins with it. */
  lastLanguage: string;
}

const STORAGE_KEY = "zoneforge.prefs";

const defaults: Preferences = {
  theme: "dark",
  density: "comfortable",
  refreshSeconds: 30,
  language: "",
  lastLanguage: "",
};

function read(): Preferences {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? { ...defaults, ...(JSON.parse(raw) as Partial<Preferences>) } : { ...defaults };
  } catch {
    return { ...defaults };
  }
}

class PreferencesStore {
  current = $state<Preferences>(read());

  apply(): void {
    const root = document.documentElement;
    const theme = this.current.theme === "system"
      ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
      : this.current.theme;

    root.setAttribute("data-theme", theme);
    root.setAttribute("data-density", this.current.density);
  }

  update(patch: Partial<Preferences>): void {
    this.current = { ...this.current, ...patch };

    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.current));
    } catch {
      // Private mode or full quota: the interface keeps working, only without
      // a remembered setting.
    }

    this.apply();
  }
}

export const preferences = new PreferencesStore();
