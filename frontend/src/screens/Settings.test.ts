// @vitest-environment happy-dom
// EN-28: Settings offers "Remove token" only while a tunnel token is saved,
// and removes it only after the user confirms in a dialog that says what
// stops working. The real Settings screen is mounted over the development
// fake supervisor (src/lib/fake.ts), with the removal call counted.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it } from "vitest";
import Settings from "./Settings.svelte";
import { fakeApi } from "../lib/fake";
import { setApi, type Api } from "../lib/api";
import { t } from "../lib/i18n";

let removals = 0;

// raced: another window removes the token just before this one does
function useFake(token: boolean, raced = false): void {
  history.replaceState({}, "", token ? "/?token=1" : "/");
  const base = fakeApi();
  const api: Api = {
    ...base,
    removeTunnelToken: async () => {
      removals++;
      if (raced) await base.removeTunnelToken();
      return base.removeTunnelToken();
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

function buttons(target: HTMLElement, name: string): HTMLButtonElement[] {
  return [...target.querySelectorAll("button")].filter((x) => x.textContent?.trim() === name);
}

/** The buttons on the screen itself, not in a dialog. */
function screenButtons(target: HTMLElement, name: string): HTMLButtonElement[] {
  return buttons(target, name).filter((b) => !b.closest("dialog"));
}

function first(list: HTMLButtonElement[]): HTMLButtonElement {
  const b = list[0];
  if (!b) throw new Error("no such button");
  return b;
}

function dialog(target: HTMLElement): HTMLDialogElement {
  const d = [...target.querySelectorAll("dialog")].find((x) => x.textContent?.includes(t("settings.removeTokenTitle")));
  if (!d) throw new Error("no remove-token dialog");
  return d;
}

describe("Settings: remove the tunnel token (EN-28)", () => {
  let target: HTMLElement;
  let cmp: ReturnType<typeof mount> | undefined;

  async function open(token: boolean, raced = false) {
    removals = 0;
    useFake(token, raced);
    target = document.createElement("div");
    document.body.appendChild(target);
    cmp = mount(Settings, { target, props: {} });
    await settle();
  }

  afterEach(() => {
    if (cmp) unmount(cmp);
    cmp = undefined;
    target.remove();
  });

  it("shows no Remove token button when no token is saved", async () => {
    await open(false);
    expect(target.textContent).toContain(t("settings.tokenNotSet"));
    expect(screenButtons(target, t("settings.removeToken"))).toHaveLength(0);
    expect(screenButtons(target, t("settings.saveToken"))).toHaveLength(1);
  });

  it("asks first, and keeping the token changes nothing", async () => {
    await open(true);
    const remove = screenButtons(target, t("settings.removeToken"));
    expect(remove).toHaveLength(1);
    expect(dialog(target).open).toBe(false);
    first(remove).click();
    await settle();
    const d = dialog(target);
    expect(d.open).toBe(true);
    // the dialog says what stops working, and the safe choice is the primary button
    expect(d.textContent).toContain(t("settings.removeTokenBody"));
    expect(d.textContent).toContain(t("settings.removeTokenNote"));
    const keep = first(buttons(d, t("settings.removeTokenKeep")));
    expect(keep.classList.contains("button-primary")).toBe(true);
    expect(removals).toBe(0);
    keep.click();
    await settle();
    expect(d.open).toBe(false);
    expect(removals).toBe(0);
    expect(screenButtons(target, t("settings.removeToken"))).toHaveLength(1);
    expect(target.textContent).not.toContain(t("settings.tokenNotSet"));
  });

  it("removes the token on confirmation and hides the button", async () => {
    await open(true);
    first(screenButtons(target, t("settings.removeToken"))).click();
    await settle();
    const d = dialog(target);
    first(buttons(d, t("settings.removeToken"))).click();
    await settle();
    expect(removals).toBe(1);
    expect(d.open).toBe(false);
    expect(target.textContent).toContain(t("settings.tokenNotSet"));
    expect(screenButtons(target, t("settings.removeToken"))).toHaveLength(0);
    expect(screenButtons(target, t("settings.saveToken"))).toHaveLength(1);
  });

  it("shows what is stored when the token was already removed elsewhere", async () => {
    await open(true, true);
    first(screenButtons(target, t("settings.removeToken"))).click();
    await settle();
    first(buttons(dialog(target), t("settings.removeToken"))).click();
    await settle();
    expect(removals).toBe(1);
    expect(target.textContent).toContain(t("settings.tokenNotSet"));
    expect(screenButtons(target, t("settings.removeToken"))).toHaveLength(0);
  });
});
