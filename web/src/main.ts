import { mount } from "svelte";
import "./app.css";
import { isLanguage, useLanguage } from "$lib/i18n";
import { preferences } from "$lib/stores/preferences.store.svelte";

preferences.apply();

// The language pack is in place before the first text is rendered. Which
// language finally applies is known once the sign-in state is loaded.
async function start(): Promise<void> {
  const target = document.getElementById("app");
  if (!target) {
    throw new Error("The root element #app is missing.");
  }

  const initial = preferences.current.lastLanguage;
  if (isLanguage(initial)) await useLanguage(initial);

  const { default: App } = await import("./App.svelte");
  mount(App, { target });
}

void start();
