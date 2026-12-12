// Contract tests between backend response and frontend type.
//
// The frontend once expected `display_name` and `records[]` while the backend
// sent `relative` and `contents`. The table stayed empty, and neither compiler
// nor build found anything - both sides were consistent on their own.
//
// These tests check the connection, not the sides.

import { describe, expect, it } from "vitest";
import type { RecordTypeInfo, RRset } from "$lib/api/types";
import type { ImportPreview } from "$features/zones/zones.api";

/** This is what GET /api/v1/nodes/{id}/zones/{zone} actually returns. */
const backendResponse = {
  zone: {
    name: "example.org",
    rrsets: [
      {
        name: "example.org.",
        relative: "@",
        type: "SOA",
        ttl: 3600,
        contents: ["ns1.example.org. hostmaster.example.org. 2026091401 10800 3600 604800 3600"],
        disabled: false,
      },
      {
        name: "www.example.org.",
        relative: "www",
        type: "A",
        ttl: 300,
        contents: ["192.0.2.10", "192.0.2.11"],
        disabled: false,
      },
    ],
  },
};

describe("record contract", () => {
  it("the answer fits the frontend type", () => {
    const rrsets: RRset[] = backendResponse.zone.rrsets;

    for (const rrset of rrsets) {
      expect(typeof rrset.name).toBe("string");
      expect(typeof rrset.relative).toBe("string");
      expect(typeof rrset.type).toBe("string");
      expect(typeof rrset.ttl).toBe("number");
      expect(Array.isArray(rrset.contents)).toBe(true);
      expect(typeof rrset.disabled).toBe("boolean");
    }
  });

  it("the apex appears as @ and not empty", () => {
    const apex = backendResponse.zone.rrsets.find((entry) => entry.name === "example.org.");
    expect(apex?.relative).toBe("@");
    expect(apex?.relative).not.toBe("");
  });

  it("a name below the zone appears without the zone suffix", () => {
    const www = backendResponse.zone.rrsets.find((entry) => entry.type === "A");
    expect(www?.relative).toBe("www");
  });

  it("contents are strings, not objects", () => {
    const www = backendResponse.zone.rrsets.find((entry) => entry.type === "A");
    expect(www?.contents).toEqual(["192.0.2.10", "192.0.2.11"]);
  });

  it("there is no display_name and no records - that was the old error", () => {
    const first = backendResponse.zone.rrsets[0] as Record<string, unknown>;
    expect(first.display_name).toBeUndefined();
    expect(first.records).toBeUndefined();
  });
});

/** This is how GET /api/v1/record-types answers. */
const recordTypesResponse = {
  types: [
    { name: "A", label: "IPv4 address", hint: "Example: 192.0.2.10", multiple: true },
    { name: "CNAME", label: "Reference to another name", hint: "Only permitted alone.", multiple: false },
  ],
};

describe("record type contract", () => {
  it("the answer fits the frontend type", () => {
    const types: RecordTypeInfo[] = recordTypesResponse.types;

    for (const entry of types) {
      expect(typeof entry.name).toBe("string");
      expect(typeof entry.label).toBe("string");
      expect(typeof entry.hint).toBe("string");
      expect(typeof entry.multiple).toBe("boolean");
    }
  });

  it("CNAME allows only one value", () => {
    const cname = recordTypesResponse.types.find((entry) => entry.name === "CNAME");
    expect(cname?.multiple).toBe(false);
  });
});

/**
 * The DNSSEC states internal/dns/dnssec returns.
 *
 * Invented names once stood in the frontend, so three of six states missed
 * their translation. This test keeps the list together.
 */
const dnssecStatesFromBackend = [
  "unsigned",
  "signed_local_only",
  "waiting_for_parent_ds",
  "secure",
  "ds_mismatch",
  "broken",
] as const;

describe("DNSSEC contract", () => {
  it("every state of the backend is translated", async () => {
    const { dnssecStatus } = await import("$lib/formatting/status");

    for (const state of dnssecStatesFromBackend) {
      const view = dnssecStatus(state);

      // An untranslated state shows up as a label equal to the raw identifier.
      expect(view.label).not.toBe(state);
      expect(view.label.length).toBeGreaterThan(0);
    }
  });

  it("critical states are critical as well", async () => {
    const { dnssecStatus } = await import("$lib/formatting/status");

    expect(dnssecStatus("ds_mismatch").tone).toBe("critical");
    expect(dnssecStatus("broken").tone).toBe("critical");
    expect(dnssecStatus("secure").tone).toBe("ok");
  });
});

/**
 * The response to POST /api/v1/account/totp.
 *
 * The frontend once read `uri` while the server sends `provisioning_uri`. The
 * field stayed empty and setting up the second factor was unusable - without
 * an error, because a missing field in JavaScript is simply `undefined`.
 */
const totpBeginResponse = {
  secret: "JBSWY3DPEHPK3PXP",
  provisioning_uri: "otpauth://totp/Zoneforge:admin?secret=JBSWY3DPEHPK3PXP&issuer=Zoneforge",
  next_step: "Enter the secret in the authenticator app and confirm the code shown.",
};

describe("TOTP contract", () => {
  it("returns key and address under the expected names", () => {
    expect(totpBeginResponse.secret).toBeTruthy();
    expect(totpBeginResponse.provisioning_uri).toContain("otpauth://");

    // The old, wrong name must not return.
    expect("uri" in totpBeginResponse).toBe(false);
  });
});


const importPreviewResponse = {
  zone: "example.org.",
  origin: "example.org.",
  parsed: 2,
  planned: [{ name: "www.example.org.", type: "A", ttl: 300, contents: ["192.0.2.10"] }],
  diff: [{ action: "create", name: "www.example.org.", type: "A", ttl: 300, contents: ["192.0.2.10"] }],
  counts: { parsed_rrsets: 2, parsed_records: 2, importable_rrsets: 1, create: 1, update: 0, unchanged: 0, delete: 0, skipped: 1 },
  skipped: ["example.org. NS: protected"],
  warnings: [],
  errors: [],
  normalizations: ["Cloudflare export detected"],
  source_format: "cloudflare",
  source_label: "Cloudflare zone export (BIND)",
  default_ttl: 300,
  input_bytes: 512,
  input_lines: 12,
  parse_ms: 2,
  primary_compare_ms: 11,
  total_ms: 14,
  replace_all_safe: true,
  comparison_available: true,
  can_apply: true,
  blocking_reasons: [],
  preview_token: "preview-token",
  applied: false,
  note: "Preview created.",
} satisfies ImportPreview;

describe("Zone import preview contract", () => {
  it("exposes diagnostics required by the import dialog", () => {
    expect(importPreviewResponse.comparison_available).toBe(true);
    expect(importPreviewResponse.can_apply).toBe(true);
    expect(importPreviewResponse.blocking_reasons).toEqual([]);
    expect(importPreviewResponse.preview_token).toBeTruthy();
    expect(importPreviewResponse.input_bytes).toBeGreaterThan(0);
    expect(importPreviewResponse.input_lines).toBeGreaterThan(0);
    expect(importPreviewResponse.parse_ms).toBeGreaterThanOrEqual(0);
    expect(importPreviewResponse.primary_compare_ms).toBeGreaterThanOrEqual(0);
    expect(importPreviewResponse.total_ms).toBeGreaterThanOrEqual(0);
  });

  it("keeps preview and apply bound to an explicit server token", () => {
    const preview: ImportPreview = importPreviewResponse;
    expect(preview.preview_token).toBe("preview-token");
    expect(preview.applied).toBe(false);
  });
});
