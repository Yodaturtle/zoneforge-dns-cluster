// Package i18n resolves user-visible texts from the language packs.
//
// Keys are dotted paths into the JSON catalogue ("zones.errors.not_found").
// Placeholders are named and written as {name}. A plural text is an object
// with the forms "one" and "other"; the form is chosen by the parameter
// "count". The format is deliberately small, because the same files are read
// by the web interface.
//
// English is the source language: every key exists there. The language of a
// text is taken from the context of the request; outside of a request the
// language of the installation applies.
package i18n

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"zoneforge/locales"
)

// P carries the named parameters of a text.
type P map[string]any

// Lang is the code of a language pack.
type Lang string

// The available language packs.
const (
	English Lang = "en"
	German  Lang = "de"
)

// Source is the language in which every key exists.
const Source = English

var (
	loadOnce sync.Once
	catalogs map[Lang]map[string]any
	warned   sync.Map
	fallback atomic.Value // Lang
)

type contextKey struct{}

// Languages returns the codes of all language packs, the source language
// first.
func Languages() []Lang {
	return []Lang{English, German}
}

// Parse returns the language pack for code. Only exact codes are known.
func Parse(code string) (Lang, bool) {
	for _, lang := range Languages() {
		if string(lang) == code {
			return lang, true
		}
	}
	return "", false
}

// SetDefault sets the language used where a context carries none.
func SetDefault(lang Lang) {
	if _, ok := Parse(string(lang)); ok {
		fallback.Store(lang)
	}
}

// Default returns the language used where a context carries none.
func Default() Lang {
	if lang, ok := fallback.Load().(Lang); ok {
		return lang
	}
	return Source
}

// WithLanguage returns a context whose texts are resolved in lang.
func WithLanguage(ctx context.Context, lang Lang) context.Context {
	return context.WithValue(ctx, contextKey{}, lang)
}

// Language returns the language of ctx, or the default.
func Language(ctx context.Context) Lang {
	if ctx != nil {
		if lang, ok := ctx.Value(contextKey{}).(Lang); ok {
			return lang
		}
	}
	return Default()
}

func load() {
	packs := map[Lang][]byte{English: locales.English, German: locales.German}
	catalogs = map[Lang]map[string]any{}
	for lang, raw := range packs {
		flat := map[string]any{}
		var tree map[string]any
		if err := json.Unmarshal(raw, &tree); err != nil {
			// The catalogues are embedded at build time; a broken file is a
			// build error that tests catch. At runtime keys are shown instead
			// of texts.
			slog.Error("language pack cannot be read", "language", string(lang), "error", err)
		}
		flatten("", tree, flat)
		catalogs[lang] = flat
	}
}

// flatten stores every text under its dotted key. Plural objects stay
// objects under the key of their text.
func flatten(prefix string, node map[string]any, out map[string]any) {
	for name, value := range node {
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		switch v := value.(type) {
		case string:
			out[key] = v
		case map[string]any:
			if isPlural(v) {
				out[key] = v
			} else {
				flatten(key, v, out)
			}
		}
	}
}

func isPlural(node map[string]any) bool {
	_, other := node["other"].(string)
	for name := range node {
		if name != "one" && name != "other" {
			return false
		}
	}
	return other
}

// T returns the text for key in the default language. It is meant for work
// that belongs to no request; inside a request TC applies.
func T(key string, params ...P) string {
	return TL(Default(), key, params...)
}

// TC returns the text for key in the language of ctx.
func TC(ctx context.Context, key string, params ...P) string {
	return TL(Language(ctx), key, params...)
}

// TL returns the text for key in lang with its placeholders filled in. A
// text missing in lang is taken from the source language. A key missing
// everywhere is logged once and returned in brackets, so it is visible
// instead of empty.
func TL(lang Lang, key string, params ...P) string {
	loadOnce.Do(load)
	var p P
	if len(params) > 0 {
		p = params[0]
	}
	entry, ok := catalogs[lang][key]
	if !ok {
		entry, ok = catalogs[Source][key]
	}
	if !ok {
		if _, seen := warned.LoadOrStore(key, true); !seen {
			slog.Warn("text missing in language pack", "key", key)
		}
		return "⟦" + key + "⟧"
	}
	text := ""
	switch v := entry.(type) {
	case string:
		text = v
	case map[string]any:
		form := "other"
		if count, ok := number(p["count"]); ok && count == 1 {
			if _, has := v["one"]; has {
				form = "one"
			}
		}
		text, _ = v[form].(string)
	}
	return fill(text, p)
}

// Has reports whether the source language pack contains key.
func Has(key string) bool {
	loadOnce.Do(load)
	_, ok := catalogs[Source][key]
	return ok
}

// Keys returns all keys of the language pack lang in sorted order.
func Keys(lang Lang) []string {
	loadOnce.Do(load)
	keys := make([]string, 0, len(catalogs[lang]))
	for key := range catalogs[lang] {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Placeholders returns the sorted placeholder names of every form of key in
// lang, joined per form. It exists for the test that keeps the packs equal.
func Placeholders(lang Lang, key string) []string {
	loadOnce.Do(load)
	var forms []string
	switch v := catalogs[lang][key].(type) {
	case string:
		forms = append(forms, placeholderNames(v))
	case map[string]any:
		for _, form := range []string{"one", "other"} {
			if text, ok := v[form].(string); ok {
				forms = append(forms, form+":"+placeholderNames(text))
			}
		}
	}
	return forms
}

func placeholderNames(text string) string {
	var names []string
	for {
		open := strings.IndexByte(text, '{')
		if open < 0 {
			break
		}
		end := strings.IndexByte(text[open:], '}')
		if end < 0 {
			break
		}
		names = append(names, text[open+1:open+end])
		text = text[open+end+1:]
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func fill(text string, p P) string {
	if len(p) == 0 || !strings.Contains(text, "{") {
		return text
	}
	var b strings.Builder
	for {
		open := strings.IndexByte(text, '{')
		if open < 0 {
			b.WriteString(text)
			return b.String()
		}
		end := strings.IndexByte(text[open:], '}')
		if end < 0 {
			b.WriteString(text)
			return b.String()
		}
		name := text[open+1 : open+end]
		b.WriteString(text[:open])
		if value, ok := p[name]; ok {
			b.WriteString(fmt.Sprint(value))
		} else {
			b.WriteString(text[open : open+end+1])
		}
		text = text[open+end+1:]
	}
}

func number(value any) (float64, bool) {
	switch v := value.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	}
	return 0, false
}
