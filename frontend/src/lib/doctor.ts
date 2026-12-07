// Doctor (ADR-0012): the screen's pure logic, so it is unit-tested. Results
// are closed-set codes from the supervisor and the panel; every sentence
// comes from the catalogue, and parameters are inserted as text (S-34).

import { en, type MessageKey } from "./i18n/en";
import type { ipc } from "./api";

/** The groups, in the screen's order (ADR-0012 section 2). */
export const GROUPS = ["services", "folders", "firewall", "tunnel", "sites", "protection", "updates", "records", "system"] as const;
export type Group = (typeof GROUPS)[number];

/**
 * Doctor's fix list, the same as the supervisor's ipc.DoctorFixMethods: each
 * fix and the one existing control method it calls ("" for Repair and the
 * fixes that open a screen). A result naming any other fix, or this fix with
 * another method, is shown as "Could not check" and offers no button.
 */
export const FIXES: Record<string, string> = {
  repair: "",
  stop_serving: "site.set_enabled",
  turn_on_blocking: "site.put",
  turn_on_updates: "update.set_check",
  check_updates: "update.check",
  go_online: "tunnel.set_offline",
  open_token: "",
  open_site: "",
  open_site_firewall: "",
  open_activity: "",
  open_backups: "",
};

/**
 * Every reason each check can give, besides the run-wide ones in ANY. The
 * catalogue test checks each pair has its title and body.
 */
export const REASONS: Record<string, string[]> = {
  "svc.supervisor": ["ok", "missing", "not_running", "no_answer"],
  "svc.identity": ["ok", "missing", "differs"],
  "svc.workers": ["ok", "not_running", "restarts"],
  "fs.acl": ["ok", "differs", "missing"],
  "fs.binaries": ["ok", "missing", "changed"],
  "fw.block_rules": ["ok", "missing", "differs", "firewall_off"],
  "tun.state": ["ok", "no_token", "down"],
  "tun.offline": ["ok", "offline"],
  "site.health": ["ok", "port_closed", "missing", "lan_target"],
  "site.exposure": ["ok", "exposed", "held", "incomplete"],
  "prot.waf": ["ok", "detect", "off"],
  "prot.own_traffic": ["ok", "blocking"],
  "prot.weakened": ["ok", "lan", "headers", "listing", "well_known"],
  "upd.health": ["ok", "off", "failed", "interrupted", "stale"],
  "upd.unfinished": ["ok", "updating", "journal", "leftover", "missing", "version", "no_answer"],
  "audit.chain": ["ok", "broken"],
  "cfg.valid": ["ok", "invalid", "restored"],
  "sys.disk": ["ok", "low"],
  "sys.outbound": ["listed"],
};

/** The checks the control panel runs itself; the SoiréeHost service runs the rest. */
export const PANEL_CHECKS = ["svc.supervisor", "svc.identity", "upd.unfinished"];

/** Reasons any check may give when it could not look. */
export const ANY = ["timeout", "unreadable", "unavailable", "not_checked", "bad_fix"];

const STATES = ["ok", "note", "problem", "unknown"];

function key(k: string): MessageKey | undefined {
  return k in en ? (k as MessageKey) : undefined;
}

/** A row as the screen shows it. */
export interface Row {
  check: ipc.DoctorCheck;
  state: "ok" | "note" | "problem" | "unknown";
  title: MessageKey;
  body: MessageKey;
  fix?: ipc.DoctorFix;
}

/**
 * Turns one result into a row. A result whose state, check, reason or fix is
 * not one the panel knows is "Could not check", never OK, with no button.
 */
export function toRow(c: ipc.DoctorCheck): Row {
  const bad = (reason: string): Row => ({
    check: c,
    state: "unknown",
    title: `doctor.any.${reason}.title` as MessageKey,
    body: `doctor.any.${reason}.body` as MessageKey,
  });
  if (!STATES.includes(c.state) || !(c.id in REASONS)) return bad("unreadable");
  if (c.fix && (!(c.fix.id in FIXES) || FIXES[c.fix.id] !== (c.fix.method ?? ""))) return bad("bad_fix");
  const title = key(`doctor.${c.id}.${c.reason}.title`) ?? key(`doctor.any.${c.reason}.title`);
  const body = key(`doctor.${c.id}.${c.reason}.body`) ?? key(`doctor.any.${c.reason}.body`);
  if (!title || !body) return bad("unreadable");
  return { check: c, state: c.state as Row["state"], title, body, fix: c.fix ?? undefined };
}

/** The rows of one group, in the order the checks came. */
export function rowsOf(rows: Row[], g: Group): Row[] {
  return rows.filter((r) => r.check.group === g);
}

export interface Summary {
  problems: number;
  notes: number;
  unknown: number;
  ok: number;
}

export function summarize(rows: Row[]): Summary {
  const s: Summary = { problems: 0, notes: 0, unknown: 0, ok: 0 };
  for (const r of rows) {
    if (r.state === "problem") s.problems++;
    else if (r.state === "note") s.notes++;
    else if (r.state === "unknown") s.unknown++;
    else s.ok++;
  }
  return s;
}

/** Parameters for a row's sentences: the result's own, as text. */
export function paramsOf(r: Row): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(r.check.params ?? {})) if (typeof v === "string") out[k] = v;
  return out;
}

/** The panel's "Details" line: the check id and the technical parameters. */
export function details(r: Row): string {
  const p = r.check.params ?? {};
  const parts = Object.keys(p)
    .filter((k) => k !== "name")
    .sort()
    .map((k) => `${k}: ${p[k] ?? ""}`);
  return [r.check.id, r.check.reason, ...parts].join(", ");
}
