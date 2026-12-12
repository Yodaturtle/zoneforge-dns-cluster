// Evaluation of synchronisation.
//
// With differing serials Zoneforge once reported "transfer running" - even
// after five hours in which nothing ran. And a secondary that never reached
// the primary looked exactly like one transferring right now.

import { describe, expect, it } from "vitest";
import { syncStatus } from "$lib/formatting/status";
import type { Placement, Zone } from "$lib/api/types";

const now = Math.floor(Date.now() / 1000);

function placement(patch: Partial<Placement>): Placement {
  return {
    node_id: "n1",
    node_name: "ns1",
    role: "primary",
    observed_state: "present",
    observed_role: "primary",
    observed_serial: 1,
    last_observed_at: new Date().toISOString(),
    observed_last_check: now,
    ...patch,
  };
}

function zone(placements: Placement[]): Zone {
  return {
    id: "z1", name: "example.org", description: "", cluster_id: "",
    management_mode: "managed", dnssec_state: "unsigned", missing_since: "",
    in_sync: true, placements, created_at: new Date(0).toISOString(), updated_at: "",
  };
}

describe("syncStatus", () => {
  it("reports in sync when all have the same serial", () => {
    const result = syncStatus(zone([
      placement({}),
      placement({ node_id: "n2", node_name: "ns2", role: "secondary", observed_role: "secondary" }),
    ]));

    expect(result.label).toBe("In sync");
    expect(result.tone).toBe("ok");
  });

  it("reports an error when a secondary has never reached the primary", () => {
    const result = syncStatus(zone([
      placement({}),
      placement({
        node_id: "n2", node_name: "ns2", role: "secondary",
        observed_role: "secondary", observed_serial: 0, observed_last_check: 0,
      }),
    ]));

    expect(result.tone).toBe("critical");
    expect(result.label).toBe("No transfer");
    expect(result.detail).toContain("ns2");
  });

  it("calls a fresh serial deviation a running transfer", () => {
    const result = syncStatus(zone([
      placement({ observed_serial: 2 }),
      placement({
        node_id: "n2", node_name: "ns2", role: "secondary",
        observed_role: "secondary", observed_serial: 1,
      }),
    ]));

    expect(result.label).toBe("Transfer running");
    expect(result.tone).toBe("warn");
  });

  it("calls an old serial deviation an error", () => {
    const threeHoursAgo = now - 3 * 3600;

    const result = syncStatus(zone([
      placement({ observed_serial: 2, observed_last_check: threeHoursAgo }),
      placement({
        node_id: "n2", node_name: "ns2", role: "secondary",
        observed_role: "secondary", observed_serial: 1,
        observed_last_check: threeHoursAgo,
      }),
    ]));

    expect(result.label).toBe("Not in sync");
    expect(result.tone).toBe("critical");
    expect(result.detail).toContain("hours");
  });

  it("a missing zone beats every other assessment", () => {
    const result = syncStatus({
      ...zone([placement({})]),
      missing_since: new Date().toISOString(),
    });

    expect(result.label).toBe("Missing");
  });
});

describe("time given for a serial deviation", () => {
  it("does not count the primary", () => {
    // The primary never has a last_check - it asks nobody. Counting it gave
    // "since unknown time" although the secondary provided a usable value.
    const threeHoursAgo = now - 3 * 3600;

    const result = syncStatus(zone([
      placement({ observed_serial: 2, observed_last_check: 0 }),
      placement({
        node_id: "n2", node_name: "ns2", role: "secondary",
        observed_role: "secondary", observed_serial: 1,
        observed_last_check: threeHoursAgo,
      }),
    ]));

    expect(result.label).toBe("Not in sync");
    expect(result.detail).toContain("hours");
    expect(result.detail).not.toContain("unknown");
  });
});

describe("freshly created zone", () => {
  function freshZone(placements: Placement[], createdSecondsAgo: number): Zone {
    return {
      ...zone(placements),
      created_at: new Date(Date.now() - createdSecondsAgo * 1000).toISOString(),
    };
  }

  const secondaryWithoutCheck = placement({
    node_id: "n2", node_name: "ns2", role: "secondary",
    observed_role: "secondary", observed_serial: 0, observed_last_check: 0,
  });

  it("reports the running transfer instead of an error", () => {
    // PowerDNS answers axfr-retrieve immediately and runs the transfer in the
    // background. Reporting a two-second-old zone in red would be wrong.
    const result = syncStatus(freshZone([placement({}), secondaryWithoutCheck], 2));

    expect(result.label).toBe("Transfer running");
    expect(result.tone).toBe("warn");
  });

  it("becomes clear after the grace period", () => {
    const result = syncStatus(freshZone([placement({}), secondaryWithoutCheck], 3600));

    expect(result.label).toBe("No transfer");
    expect(result.tone).toBe("critical");
  });
});

describe("one source for being in sync", () => {
  it("tile and list count the same zones", () => {
    // The overview once showed "2 / 2 in sync" and "1 / 2" one line below,
    // because the tile took the number from the server and the list computed
    // its own. Both ways must give the same result.
    const list: Zone[] = [
      zone([placement({}), placement({
        node_id: "n2", node_name: "ns2", role: "secondary",
        observed_role: "secondary",
      })]),
      zone([placement({ observed_serial: 2 }), placement({
        node_id: "n2", node_name: "ns2", role: "secondary",
        observed_role: "secondary", observed_serial: 1,
      })]),
    ];

    const inSync = list.filter((entry) => syncStatus(entry).tone === "ok").length;
    expect(inSync).toBe(1);
  });
});
