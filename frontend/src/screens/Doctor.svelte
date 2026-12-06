<script lang="ts">
  import { onMount } from "svelte";
  import Dialog from "../components/Dialog.svelte";
  import StatusMark from "../components/StatusMark.svelte";
  import VisibleText from "../components/VisibleText.svelte";
  import { api, type ipc } from "../lib/api";
  import { t, type MessageKey } from "../lib/i18n";
  import { applyConfig, refreshStatus, toastDone, toastError, withConfirmation } from "../lib/state.svelte";
  import { clock, type Tone } from "../lib/status";
  import { setupOK, setupProblem } from "../lib/setup";
  import { GROUPS, details, paramsOf, rowsOf, summarize, toRow, type Group, type Row } from "../lib/doctor";
  import type { Screen } from "../lib/nav";

  // Doctor (ADR-0012): runs when the screen opens and on "Check again",
  // nothing else (owner decision 1). Every fix is one existing call or
  // Repair, shown first in a dialog and run only on "Go ahead"; a weakening
  // call still gets the supervisor's own confirmation (S-77).
  let { go }: { go: (s: Screen, siteId?: string) => void } = $props();

  let rows = $state<Row[]>([]);
  let running = $state(false);
  let supervisorDown = $state(false);
  let checkedAt = $state("");
  let announce = $state("");
  let lastRun = 0;
  let openGroups = $state<Record<string, boolean>>({});
  let fixing = $state<Row | undefined>();
  let busy = $state<string | undefined>(); // the check id whose fix runs

  // the supervisor answers a caller at most once every few seconds with a
  // new run (ADR-0012 section 4); a re-run after a fix waits for that
  const callerGap = 5500;

  async function collect(): Promise<Row[]> {
    // one after the other: the panel's own "is the service answering" check
    // must not wait behind a long doctor.run on the same connection
    const [local] = await Promise.allSettled([api().doctorLocal()]);
    const [remote] = await Promise.allSettled([api().doctorRun()]);
    const out: ipc.DoctorCheck[] = [];
    if (local.status === "fulfilled") out.push(...local.value);
    supervisorDown = remote.status !== "fulfilled";
    if (remote.status === "fulfilled") out.push(...remote.value.checks);
    lastRun = Date.now();
    return out.map(toRow);
  }

  async function run() {
    if (running) return;
    running = true;
    announce = "";
    try {
      rows = await collect();
      checkedAt = clock(new Date().toISOString());
      const s = summarize(rows);
      announce = t("doctor.announce", { problems: s.problems, notes: s.notes });
    } finally {
      running = false;
    }
  }

  // after a fix, that group's checks are run again
  async function rerunGroup(g: string) {
    const wait = lastRun + callerGap - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    const fresh = await collect();
    rows = [...rows.filter((r) => r.check.group !== g), ...fresh.filter((r) => r.check.group === g)];
  }

  // once when the screen opens, and on "Check again" only (owner decision 1)
  onMount(() => {
    void run();
  });

  const summary = $derived(summarize(rows));
  const tones: Record<Row["state"], Tone> = { ok: "ok", note: "warning", problem: "danger", unknown: "off" };

  function text(key: MessageKey, r: Row): string {
    return t(key, paramsOf(r));
  }

  const changing = ["repair", "stop_serving", "turn_on_blocking", "turn_on_updates", "check_updates", "go_online"];

  function choose(r: Row) {
    const f = r.fix;
    if (!f) return;
    if (changing.includes(f.id)) {
      fixing = r;
      return;
    }
    if (f.id === "open_token") go("settings");
    else if (f.id === "open_activity") go("activity", f.site_id);
    else if (f.id === "open_backups") go("backups");
    else go("sites", f.site_id);
  }

  function siteName(r: Row): string {
    return r.check.params?.name ?? r.fix?.site_id ?? "";
  }

  async function apply(r: Row) {
    const f = r.fix!;
    fixing = undefined;
    busy = r.check.id;
    try {
      switch (f.id) {
        case "repair": {
          const res = await api().runSetup("repair");
          if (!setupOK(res)) throw new Error(setupProblem(res));
          break;
        }
        case "stop_serving":
          applyConfig(await withConfirmation((tok) => api().setSiteEnabled(f.site_id ?? "", false, tok)));
          break;
        case "turn_on_blocking": {
          // the settings as saved now, so nothing else about the site changes
          const fresh = await api().config();
          applyConfig(fresh);
          const site = fresh.config.sites.find((s) => s.id === f.site_id);
          if (!site) throw new Error(t("error.generic"));
          const next = { ...site, firewall: { ...site.firewall, mode: "block" } };
          applyConfig(await withConfirmation((tok) => api().putSite(next, tok)));
          break;
        }
        case "turn_on_updates":
          applyConfig(await withConfirmation((tok) => api().setUpdateCheck(true, tok)));
          break;
        case "check_updates":
          await api().checkForUpdates();
          break;
        case "go_online":
          applyConfig(await api().setOffline(false));
          break;
      }
      await refreshStatus();
      toastDone(t("doctor.fixDone"));
      await rerunGroup(r.check.group);
    } catch (e) {
      // a declined confirmation leaves the row as it was
      toastError(e, t("error.generic"));
    } finally {
      busy = undefined;
    }
  }

  function whatKey(id: string): MessageKey {
    return `doctor.fixWhat.${id}` as MessageKey;
  }
</script>

<main class="screen">
  <div class="screen-head">
    <h1>{t("doctor.title")}</h1>
    <button class="button button-primary" type="button" disabled={running} onclick={run}>
      {running ? t("doctor.checking") : t("doctor.checkAgain")}
    </button>
  </div>
  <p class="screen-intro">{t("doctor.intro")}</p>
  {#if checkedAt}
    <p class="doctor-summary">
      {t("doctor.summary", { problems: summary.problems, notes: summary.notes, time: checkedAt })}{#if summary.unknown}. {t("doctor.summaryUnknown", { unknown: summary.unknown })}{/if}
    </p>
  {/if}
  <p class="visually-hidden" role="status" aria-live="polite">{announce}</p>
  {#if supervisorDown && checkedAt}
    <p class="doctor-notice">{t("doctor.notAnswering")}</p>
  {/if}

  <div class="checklist-scroll">
    {#each GROUPS as g (g)}
      {@const all = rowsOf(rows, g as Group)}
      {@const open = all.filter((r) => r.state !== "ok")}
      {@const passed = all.filter((r) => r.state === "ok")}
      {#if all.length}
        <section class="group" aria-labelledby="dg-{g}">
          <h2 id="dg-{g}">{t(`doctor.group.${g}` as MessageKey)}</h2>
          <ul class="checklist">
            {#each open as r, i (r.check.id + i)}
              {@render row(r)}
            {/each}
            {#if passed.length}
              <li class="check doctor-passed">
                <StatusMark tone="ok" text={t("doctor.state.ok")} />
                <div>
                  <button class="button button-subtle" type="button" aria-expanded={!!openGroups[g]} onclick={() => (openGroups[g] = !openGroups[g])}>
                    {t("doctor.passed", { n: passed.length })}
                  </button>
                </div>
              </li>
              {#if openGroups[g]}
                {#each passed as r, i (r.check.id + "ok" + i)}
                  {@render row(r)}
                {/each}
              {/if}
            {/if}
          </ul>
        </section>
      {/if}
    {/each}
  </div>
</main>

{#snippet row(r: Row)}
  <li class="check">
    <StatusMark tone={tones[r.state]} text={t(`doctor.state.${r.state}` as MessageKey)} />
    <div>
      <p class="check-name"><VisibleText text={text(r.title, r)} /></p>
      <p class="check-what"><VisibleText text={text(r.body, r)} /></p>
      <details class="doctor-details">
        <summary>{t("doctor.details")}</summary>
        <p>
          {t("doctor.detailsFrom", { source: t(r.check.id === "svc.supervisor" || r.check.id === "svc.identity" ? "doctor.source.panel" : "doctor.source.supervisor") })}:
          <VisibleText text={details(r)} />
        </p>
      </details>
    </div>
    {#if r.fix}
      <button class="button" type="button" disabled={!!busy} onclick={() => choose(r)}>
        {busy === r.check.id ? t("doctor.fixRunning") : t(`doctor.fix.${r.fix.id}` as MessageKey)}
      </button>
    {/if}
  </li>
{/snippet}

<Dialog open={!!fixing} title={fixing?.fix ? t(`doctor.fix.${fixing.fix.id}` as MessageKey) : ""} onclose={() => (fixing = undefined)}>
  {#if fixing?.fix}
    <p class="dialog-lead"><VisibleText text={t(whatKey(fixing.fix.id), { name: siteName(fixing) })} /></p>
  {/if}
  {#snippet actions()}
    <button class="button" type="button" onclick={() => fixing && apply(fixing)}>{t("doctor.fixGo")}</button>
    <!-- svelte-ignore a11y_autofocus -->
    <button class="button button-primary" type="button" autofocus onclick={() => (fixing = undefined)}>{t("doctor.fixKeep")}</button>
  {/snippet}
</Dialog>
