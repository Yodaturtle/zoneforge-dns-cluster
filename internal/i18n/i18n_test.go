package i18n

import (
	"context"
	"reflect"
	"testing"
)

func TestFillAndPlural(t *testing.T) {
	loadOnce.Do(func() {})
	catalogs = map[Lang]map[string]any{
		English: {
			"a.hello": "Hello {name}",
			"a.items": map[string]any{"one": "{count} entry", "other": "{count} entries"},
			"a.only":  "source only",
		},
		German: {
			"a.hello": "Hallo {name}",
			"a.items": map[string]any{"one": "{count} Eintrag", "other": "{count} Einträge"},
		},
	}
	t.Cleanup(func() { load() })

	if got := TL(German, "a.hello", P{"name": "Welt"}); got != "Hallo Welt" {
		t.Fatalf("fill: %q", got)
	}
	if got := TL(German, "a.items", P{"count": 1}); got != "1 Eintrag" {
		t.Fatalf("one: %q", got)
	}
	if got := TL(English, "a.items", P{"count": 3}); got != "3 entries" {
		t.Fatalf("other: %q", got)
	}
	if got := TL(German, "a.missing"); got != "⟦a.missing⟧" {
		t.Fatalf("missing: %q", got)
	}
	if got := TL(English, "a.hello"); got != "Hello {name}" {
		t.Fatalf("no params: %q", got)
	}
	if got := TL(German, "a.only"); got != "source only" {
		t.Fatalf("fallback to source: %q", got)
	}
}

func TestLanguageOfContext(t *testing.T) {
	previous := Default()
	t.Cleanup(func() { SetDefault(previous) })

	SetDefault(German)
	if got := Language(context.Background()); got != German {
		t.Fatalf("default: %q", got)
	}
	ctx := WithLanguage(context.Background(), English)
	if got := Language(ctx); got != English {
		t.Fatalf("context: %q", got)
	}
	if got := Language(context.WithoutCancel(ctx)); got != English {
		t.Fatalf("detached context: %q", got)
	}
	SetDefault("xx")
	if got := Default(); got != German {
		t.Fatalf("unknown default accepted: %q", got)
	}
	if _, ok := Parse("de-DE"); ok {
		t.Fatal("only exact codes are language packs")
	}
}

// Every language pack carries the same keys with the same placeholders as
// the source language.
func TestLanguagePacksMatchSource(t *testing.T) {
	source := Keys(Source)
	if len(source) == 0 {
		t.Fatal("source language pack is empty")
	}
	for _, lang := range Languages() {
		if lang == Source {
			continue
		}
		if keys := Keys(lang); !reflect.DeepEqual(keys, source) {
			have := map[string]bool{}
			for _, key := range keys {
				have[key] = true
			}
			for _, key := range source {
				if !have[key] {
					t.Errorf("%s: key %s is missing", lang, key)
				}
				delete(have, key)
			}
			for key := range have {
				t.Errorf("%s: key %s does not exist in the source language", lang, key)
			}
		}
		for _, key := range source {
			want, got := Placeholders(Source, key), Placeholders(lang, key)
			if !reflect.DeepEqual(want, got) {
				t.Errorf("%s: %s has placeholders %v, source has %v", lang, key, got, want)
			}
		}
	}
}
