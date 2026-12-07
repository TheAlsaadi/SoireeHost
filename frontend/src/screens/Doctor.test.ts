// @vitest-environment happy-dom
// Doctor (ADR-0012): every check and reason has its catalogue keys, results
// the panel does not know are "Could not check", parameters render as text
// (S-34), and a fix shows its dialog before any binding is called (S-77).
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import Doctor from "./Doctor.svelte";
import { setApi, type Api, type ipc } from "../lib/api";
import { en } from "../lib/i18n/en";
import { ANY, FIXES, GROUPS, REASONS, toRow } from "../lib/doctor";
import { answerConfirmation, app, confirmation } from "../lib/state.svelte";

const has = (k: string) => k in en;

describe("Doctor catalogue", () => {
  it("has a title and body for every check and reason", () => {
    for (const [id, reasons] of Object.entries(REASONS)) {
      for (const r of reasons) {
        expect(has(`doctor.${id}.${r}.title`), `doctor.${id}.${r}.title`).toBe(true);
        expect(has(`doctor.${id}.${r}.body`), `doctor.${id}.${r}.body`).toBe(true);
      }
    }
    for (const r of ANY) {
      expect(has(`doctor.any.${r}.title`) && has(`doctor.any.${r}.body`), r).toBe(true);
    }
    for (const g of GROUPS) expect(has(`doctor.group.${g}`), g).toBe(true);
    for (const s of ["ok", "note", "problem", "unknown"]) expect(has(`doctor.state.${s}`), s).toBe(true);
    for (const [f, method] of Object.entries(FIXES)) {
      expect(has(`doctor.fix.${f}`), f).toBe(true);
      // every fix that calls something says first what it will do
      if (method || f === "repair") expect(has(`doctor.fixWhat.${f}`), f).toBe(true);
    }
  });

  it("keeps the fix list to the owner's decision 2", () => {
    expect(new Set(Object.values(FIXES))).toEqual(new Set(["", "site.set_enabled", "site.put", "update.set_check", "update.check", "tunnel.set_offline"]));
  });

  it("shows a result it does not know as Could not check, without a fix", () => {
    const base = { id: "prot.waf", group: "protection", state: "note", reason: "off", params: { site: "a", name: "A" } };
    expect(toRow({ ...base, fix: { id: "turn_on_blocking", method: "site.put", site_id: "a" } }).fix?.id).toBe("turn_on_blocking");
    for (const fix of [
      { id: "format_disk", method: "site.remove" },
      { id: "stop_serving", method: "site.remove", site_id: "a" },
      { id: "repair", method: "config.import" },
    ]) {
      const r = toRow({ ...base, fix });
      expect(r.state).toBe("unknown");
      expect(r.fix).toBeUndefined();
    }
    expect(toRow({ ...base, state: "fine" }).state).toBe("unknown");
    expect(toRow({ ...base, id: "sys.mystery" }).state).toBe("unknown");
    expect(toRow({ ...base, reason: "nonsense" }).state).toBe("unknown");
    // a run-wide reason falls back to the shared sentences
    expect(toRow({ ...base, state: "unknown", reason: "timeout" }).title).toBe("doctor.any.timeout.title");
  });

  it("names the part that is down when a check could not look", () => {
    // the panel's version comparison needs the SoiréeHost service
    const unfinished = toRow({ id: "upd.unfinished", group: "updates", state: "unknown", reason: "no_answer" });
    expect(unfinished.state).toBe("unknown");
    expect(en[unfinished.title]).toBe("SoiréeHost's service did not answer");
    expect(en[unfinished.body]).not.toContain("web server");
    // the exposure scan needs the web server
    const exposure = toRow({ id: "site.exposure", group: "sites", state: "unknown", reason: "unavailable" });
    expect(en[exposure.title]).toBe("The web server is not running");
  });
});

const evilName = '<img src=x onerror="window.__pwned=1">Blog';

function result(checks: ipc.DoctorCheck[]): ipc.DoctorResult {
  return { checks, started: new Date().toISOString(), duration_ms: 3 };
}

const supervisorChecks: ipc.DoctorCheck[] = [
  { id: "svc.workers", group: "services", state: "ok", reason: "ok", params: { role: "web" } },
  { id: "site.exposure", group: "sites", state: "problem", reason: "exposed", params: { site: "blog", name: evilName, count: "2" }, fix: { id: "stop_serving", method: "site.set_enabled", site_id: "blog" } },
  { id: "prot.waf", group: "protection", state: "note", reason: "off", params: { site: "blog", name: evilName }, fix: { id: "turn_on_blocking", method: "site.put", site_id: "blog" } },
  { id: "sys.disk", group: "system", state: "ok", reason: "ok", params: { free_mb: "9000" } },
  { id: "sys.outbound", group: "system", state: "ok", reason: "listed" },
];

let calls: string[] = [];
let args: Record<string, unknown[]> = {};
let putConfirmation = false;

function stubApi(): Api {
  const never = () => new Promise<never>(() => {});
  const cfg = { revision: 2, config: app.config!, warnings: [] };
  return new Proxy({} as Api, {
    get: (_t, prop: string) => {
      const record =
        (fn: (...a: unknown[]) => unknown) =>
        async (...a: unknown[]) => {
          calls.push(prop);
          args[prop] = a;
          return fn(...a);
        };
      switch (prop) {
        case "doctorLocal":
          return record(() => [{ id: "svc.supervisor", group: "services", state: "ok", reason: "ok" }]);
        case "doctorRun":
          return record(() => result(supervisorChecks));
        case "status":
          return record(() => ({}));
        case "config":
          return record(() => ({ revision: 3, config: { ...app.config!, sites: [{ ...app.config!.sites[0]!, name: "Saved name" }] }, warnings: [] }));
        case "setSiteEnabled":
          return record(() => cfg);
        case "putSite":
          return record((_s, tok) => {
            if (putConfirmation && !tok) {
              throw { code: "confirmation_required", message: "", confirmation: { token: "t1", sentences: ["SUPERVISOR SENTENCE"], expires: "" } };
            }
            return cfg;
          });
        case "onFolderDropped":
          return () => () => {};
      }
      return never;
    },
  });
}

async function settle() {
  for (let i = 0; i < 20; i++) {
    await Promise.resolve();
    flushSync();
  }
}

function button(target: HTMLElement, text: string): HTMLButtonElement {
  const b = [...target.querySelectorAll("button")].find((x) => x.textContent?.trim() === text);
  expect(b, `button ${text}`).toBeDefined();
  return b as HTMLButtonElement;
}

describe("Doctor screen", () => {
  let target: HTMLElement;
  let cmp: ReturnType<typeof mount> | undefined;
  let went: string[];

  beforeEach(() => {
    calls = [];
    args = {};
    went = [];
    putConfirmation = false;
    setApi(stubApi());
    app.config = {
      version: 1,
      listen: "127.0.0.1:8787",
      server: {} as never,
      tunnel: {} as never,
      updates: { off: false },
      sites: [{ id: "blog", name: evilName, enabled: true, hostnames: [], type: "static", firewall: { mode: "off", paranoia_level: 1 } } as never],
    };
    target = document.createElement("div");
    document.body.append(target);
    (window as unknown as { __pwned?: number }).__pwned = 0;
    // happy-dom's dialog may lack the modal methods
    const proto = HTMLDialogElement.prototype as unknown as { showModal?: () => void; close?: () => void };
    proto.showModal ??= function (this: HTMLDialogElement) {
      this.setAttribute("open", "");
    };
    proto.close ??= function (this: HTMLDialogElement) {
      this.removeAttribute("open");
    };
  });

  afterEach(() => {
    if (cmp) unmount(cmp);
    cmp = undefined;
    target.remove();
    if (confirmation.open) answerConfirmation(false);
  });

  it("runs once when it opens and shows each row with a state word", async () => {
    cmp = mount(Doctor, { target, props: { go: (s: string) => went.push(s) } });
    await settle();
    expect(calls.filter((c) => c === "doctorRun").length).toBe(1);
    expect(calls).toContain("doctorLocal");
    expect(target.textContent).toContain("1 problems, 1 notes");
    expect(target.querySelector('[role="status"]')?.textContent).toContain("Doctor finished: 1 problems, 1 notes.");
    expect(target.textContent).toContain("Problem");
    expect(target.textContent).toContain("Note");
    // OK rows are folded per group
    expect(target.textContent).toContain("2 checks passed");
    expect(target.textContent).not.toContain("There is enough free space");
    // the last group, This PC
    const folds = [...target.querySelectorAll("button")].filter((x) => x.textContent?.trim() === "2 checks passed");
    expect(folds.length).toBe(2);
    expect(folds[1]?.getAttribute("aria-expanded")).toBe("false");
    folds[1]?.click();
    await settle();
    expect(target.textContent).toContain("There is enough free space");
  });

  it("shows a stopped service as the cause, from this control panel", async () => {
    const stopped: ipc.DoctorCheck[] = [
      { id: "svc.supervisor", group: "services", state: "problem", reason: "not_running", fix: { id: "repair" } },
      { id: "upd.unfinished", group: "updates", state: "unknown", reason: "no_answer" },
    ];
    setApi(
      new Proxy({} as Api, {
        get: (_t, prop: string) => {
          if (prop === "doctorLocal") return async () => stopped;
          if (prop === "doctorRun") return () => Promise.reject(new Error("no pipe"));
          return () => new Promise<never>(() => {});
        },
      }),
    );
    cmp = mount(Doctor, { target, props: { go: () => {} } });
    await settle();
    expect(target.textContent).toContain(en["doctor.notAnswering"]);
    expect(target.textContent).toContain("This check needs it, to compare the installed version with the running one.");
    expect(target.textContent).not.toContain("web server");
    expect(target.textContent).toContain("From this control panel");
    expect(target.textContent).not.toContain("From the SoiréeHost service");
  });

  it("renders a site name with markup as characters (S-34)", async () => {
    cmp = mount(Doctor, { target, props: { go: () => {} } });
    await settle();
    expect(target.textContent).toContain(`${evilName} is serving files that look like secrets`);
    expect(target.querySelectorAll("img, [onerror]").length).toBe(0);
    expect((window as unknown as { __pwned?: number }).__pwned).toBe(0);
  });

  it("shows a fix's dialog before calling anything, and a declined dialog calls nothing", async () => {
    cmp = mount(Doctor, { target, props: { go: () => {} } });
    await settle();
    button(target, "Stop serving").click();
    await settle();
    expect(calls).not.toContain("setSiteEnabled");
    const dialog = document.querySelector("dialog[open]");
    expect(dialog?.textContent).toContain("stops being served");
    button(document.body, "Cancel").click();
    await settle();
    expect(calls).not.toContain("setSiteEnabled");

    button(target, "Stop serving").click();
    await settle();
    button(document.body, "Go ahead").click();
    await settle();
    expect(calls).toContain("setSiteEnabled");
    // the fix's own parameters: this site, switched off, no token
    expect(args.setSiteEnabled).toEqual(["blog", false, ""]);
  });

  it("passes a weakening answer's own sentences to the confirmation, and a decline changes nothing", async () => {
    putConfirmation = true;
    cmp = mount(Doctor, { target, props: { go: () => {} } });
    await settle();
    button(target, "Turn on blocking").click();
    await settle();
    button(document.body, "Go ahead").click();
    await settle();
    expect(confirmation.open).toBe(true);
    expect(confirmation.sentences).toEqual(["SUPERVISOR SENTENCE"]);
    // the site as saved now, with blocking on and nothing else changed
    const sent = args.putSite?.[0] as { name: string; firewall: { mode: string } };
    expect(sent.firewall.mode).toBe("block");
    expect(sent.name).toBe("Saved name");
    answerConfirmation(false);
    await settle();
    expect(calls.filter((c) => c === "putSite").length).toBe(1);
    expect(target.textContent).toContain("The firewall is off for");
  });
});
