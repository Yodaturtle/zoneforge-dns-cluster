// Package locales holds the language packs shared by the server and the web
// interface. Every text a user can see comes from here.
package locales

import _ "embed"

// English is the source language pack as JSON. Every key exists here.
//
//go:embed en.json
var English []byte

// German is the German language pack as JSON.
//
//go:embed de.json
var German []byte
