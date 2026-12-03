// @vitest-environment happy-dom
// First run and "My own domain" (EN-4): the token is set in Settings and the
// user comes back to the same step; the hostname is asked for before "Go
// live" and saved with the site. The whole App is mounted over the
// development fake supervisor (src/lib/fake.ts), started without sites.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App.svelte";
import { fakeApi } from "../lib/fake";
import { setApi, type Api, type config } from "../lib/api";
import { app } from "../lib/state.svelte";
import { t } from "../lib/i18n";

let puts: config.Site[] = [];
let quickShares: string[] = [];

function useFake(query: string): void {
  history.replaceState({}, "", "/?" + query);
  const base = fakeApi();
  const api: Api = {
    ...base,
    putSite: async (s, tok) => {
      puts.push(s);
      return base.putSite(s, tok);
    },
    startQuickShare: async (id) => {
      quickShares.push(id);
      return base.startQuickShare(id);
    },
  };
  setApi(api);
}

async function settle() {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve();
    flushSync();
  }
}

function button(target: HTMLElement, name: string): HTMLButtonElement {
  const b = [...target.querySelectorAll("button")].find((x) => x.textContent?.includes(name));
  if (!b) throw new Error(`no button ${name}`);
  return b;
}

async function press(target: HTMLElement, name: string) {
  button(target, name).click();
  await settle();
}

function tunnelRadio(target: HTMLElement): HTMLInputElement {
  return target.querySelector<HTMLInputElement>('input[type="radio"][value="tunnel"]')!;
}

async function choose(target: HTMLElement, value: "quick" | "tunnel") {
  target.querySelector<HTMLInputElement>(`input[type="radio"][value="${value}"]`)!.click();
  await settle();
}

function hostField(target: HTMLElement): HTMLTextAreaElement | null {
  return target.querySelector<HTMLTextAreaElement>("#fr-hosts");
}

async function typeInto(el: HTMLInputElement | HTMLTextAreaElement, value: string) {
  el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  await settle();
}

/** Step 1 (a folder) to step 2. */
async function toStep2(target: HTMLElement) {
  await press(target, t("form.chooseFolder"));
  await press(target, t("first.next"));
  expect(target.textContent).toContain(t("first.step2"));
}

describe("first run: my own domain (EN-4)", () => {
  let target: HTMLElement;
  let cmp: ReturnType<typeof mount> | undefined;

  async function start(query: string) {
    useFake(query);
    target = document.createElement("div");
    document.body.append(target);
    cmp = mount(App, { target });
    await settle();
    expect(target.textContent).toContain(t("first.title"));
  }

  beforeEach(() => {
    puts = [];
    quickShares = [];
    app.status = undefined;
    app.config = undefined;
    app.failed = false;
  });

  afterEach(() => {
    if (cmp) unmount(cmp);
    cmp = undefined;
    target.remove();
  });

  it("sends the user to the token settings and back to the same step", async () => {
    await start("empty=1");
    await toStep2(target);

    // locked, and says why, with a way to unlock it
    expect(tunnelRadio(target).disabled).toBe(true);
    expect(tunnelRadio(target).getAttribute("aria-describedby")).toBe("fr-token-needed");
    expect(target.textContent).toContain(t("first.tokenNeeded"));

    await press(target, t("first.openSettings"));
    expect([...target.querySelectorAll("h1")].map((h) => h.textContent)).toContain(t("settings.title"));
    expect(target.querySelector("main.first-run")?.hasAttribute("hidden")).toBe(true);

    const token = target.querySelector<HTMLInputElement>("#s-token")!;
    token.value = "a-test-token";
    token.form!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await settle();
    expect(token.value).toBe("");

    await press(target, t("first.backToSetup"));
    const main = target.querySelector("main.first-run")!;
    expect(main.hasAttribute("hidden")).toBe(false);
    expect([...target.querySelectorAll("h1")].map((h) => h.textContent)).toEqual([t("first.title")]);
    // the same step, with the choice unlocked and made
    expect(target.textContent).toContain(t("first.step2"));
    expect(tunnelRadio(target).disabled).toBe(false);
    expect(tunnelRadio(target).checked).toBe(true);
    expect(hostField(target)).not.toBeNull();
    expect(document.activeElement?.tagName).toBe("H2");

    // what was chosen in step 1 was kept
    await typeInto(hostField(target)!, "Blog.Example.com");
    await press(target, t("first.next"));
    expect(target.textContent).toContain("new-site");
    expect(target.textContent).toContain("blog.example.com");
    await press(target, t("first.goLive"));

    expect(puts).toHaveLength(1);
    expect(puts[0]!.hostnames).toEqual(["blog.example.com"]);
    expect(puts[0]!.static?.root).toBe("C:\\Sites\\new-site");
    expect(quickShares).toEqual([]);
  });

  it("asks for a hostname before Go live, and says so when it is missing", async () => {
    await start("empty=1&token=1");
    await toStep2(target);

    expect(tunnelRadio(target).disabled).toBe(false);
    expect(target.textContent).not.toContain(t("first.openSettings"));
    await choose(target, "tunnel");
    const field = hostField(target)!;
    expect(field).not.toBeNull();
    // labelled, with its help
    expect(target.querySelector(`label[for="fr-hosts"]`)?.textContent).toBe(t("first.hostnames"));
    expect(field.getAttribute("aria-describedby")).toBe("fr-hosts-help");

    await press(target, t("first.next"));
    expect(target.textContent).toContain(t("first.step2"));
    expect(target.querySelector("#fr-hosts-problem")?.textContent).toContain(t("first.needHostname"));
    expect(target.querySelector("#fr-hosts-problem")?.getAttribute("role")).toBe("alert");
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(field.getAttribute("aria-describedby")).toBe("fr-hosts-help fr-hosts-problem");
    expect(document.activeElement).toBe(field);

    // whitespace is not a hostname
    await typeInto(field, "  \n ");
    expect(target.querySelector("#fr-hosts-problem")).toBeNull();
    await press(target, t("first.next"));
    expect(target.querySelector("#fr-hosts-problem")).not.toBeNull();
    expect(puts).toHaveLength(0);

    // the site form's rules: one per line, spaces or commas, lower case
    await typeInto(field, "Blog.Example.com, www.example.com\nshop.example.com");
    await press(target, t("first.next"));
    expect(target.textContent).toContain(t("first.step3"));
    await press(target, t("first.goLive"));

    expect(puts[0]!.hostnames).toEqual(["blog.example.com", "www.example.com", "shop.example.com"]);
    expect(puts[0]!.enabled).toBe(true);
    expect(quickShares).toEqual([]);
  });

  it("leaves quick share as it was: no hostname asked, none saved", async () => {
    await start("empty=1&token=1");
    await toStep2(target);
    expect(hostField(target)).toBeNull();
    await press(target, t("first.next"));
    await press(target, t("first.goLive"));
    expect(puts[0]!.hostnames).toEqual([]);
    expect(quickShares).toEqual([puts[0]!.id]);
  });

  it("forgets a hostname typed for the tunnel when quick share is chosen after all", async () => {
    await start("empty=1&token=1");
    await toStep2(target);
    await choose(target, "tunnel");
    await typeInto(hostField(target)!, "blog.example.com");
    await choose(target, "quick");
    await press(target, t("first.next"));
    await press(target, t("first.goLive"));
    expect(puts[0]!.hostnames).toEqual([]);
    expect(quickShares).toHaveLength(1);
  });
});
