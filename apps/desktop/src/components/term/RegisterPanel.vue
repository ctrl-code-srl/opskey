<script setup lang="ts">
import { ask } from "@tauri-apps/plugin-dialog";
import { computed, reactive, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import Modal from "@/components/ui/Modal.vue";
import { api, type RegisterAction, type SecurityRegister, type Severity, type VerifyOutcome } from "@/lib/api";
import { busyKind, runBatch } from "@/lib/jobs";
import { EVENT_LABEL, OUTCOME_LABEL, STATUS_LABEL, checkTarget, cveUrl, isCve, registerRows, type Row, type ViewStatus } from "@/lib/register";
import { SEVERITIES, SEVERITY_INFO } from "@/lib/servers";
import { useApp } from "@/stores/app";

/** Registro dei riscontri di un server: stati, storia, azioni e verifica puntuale. */
const props = defineProps<{ serverId: string }>();
const app = useApp();

const item = computed(() => app.items.find((i) => i.id === props.serverId));
const reg = ref<SecurityRegister | null>(null);
const busy = computed(() => busyKind(props.serverId));
const err = ref("");

async function load() {
  if (!app.unlocked) return void (reg.value = null);
  reg.value = (await app.run(api.securityRegister(props.serverId))) ?? null;
}
// si ricarica a fine lavoro (anche partito da un'altra sezione) e quando la voce cambia
watch([() => props.serverId, busy, item], load, { immediate: true });

const cveOnly = ref(false);
const statusFilter = ref<ViewStatus | "">("");
const sevFilter = ref<Severity | "">("");
const all = computed(() => registerRows(reg.value));
const rows = computed(() => all.value.filter((r) => (!cveOnly.value || isCve(r.id)) && (!statusFilter.value || r.status === statusFilter.value) && (!sevFilter.value || r.state.severity === sevFilter.value)));

const fmt = (ts: number) => new Date(ts * 1000).toLocaleString("it-IT");
const scanned = computed(() => reg.value?.scan?.scanned_at ?? 0);
const age = computed(() => {
  const days = Math.floor((Date.now() / 1000 - scanned.value) / 86_400);
  return days < 1 ? "meno di un giorno fa" : days === 1 ? "1 giorno fa" : `${days} giorni fa`;
});
const unreconciled = computed(() => !!scanned.value && (reg.value?.security?.analyzed_at ?? 0) < scanned.value);

async function job(kind: "security" | "verify", label: string, step: () => Promise<unknown>) {
  err.value = "";
  const id = props.serverId;
  const after = async () => {
    if (app.unlocked) await app.run(app.refresh());
  };
  const res = await runBatch({ kind, label, errorLabel: `${label}: errore`, targets: [{ id, title: item.value?.title ?? id }], step, after });
  err.value = res.failed.get(id) ?? "";
  await load();
}

/** Nuova raccolta e riconciliazione: è l'unica cosa che chiude un riscontro. */
const rescan = () => {
  const id = props.serverId;
  return job("security", "Nuova scansione", async () => {
    await api.serverScan(id);
    await api.securityScan(id);
  });
};

const asking = ref(false);
async function verify(row: Row) {
  if (isCve(row.id)) {
    const yes = await ask("La correzione di una CVE la conferma la scansione. Rilanciarla ora?", { title: "Verifica CVE", okLabel: "Rilancia la scansione" });
    if (yes) await rescan();
    return;
  }
  const target = checkTarget(row.id);
  if (!target) return openForm("manual", row);
  const id = props.serverId;
  const host = item.value?.server?.host ?? "";
  let probe = false;
  if (!target.udp) {
    asking.value = true;
    try {
      // conferma ogni volta, mai ricordata
      probe = await ask(
        `Posso provare a connettermi a ${host}:${target.port} dal tuo PC? Su alcune reti aziendali il tentativo può essere registrato o segnalato.${item.value?.server?.jump_host_id ? "\n\nIl tentativo è diretto: non passa dal jump host." : ""}`,
        { title: "Prova di connessione", kind: "warning", okLabel: "Prova", cancelLabel: "Salta" },
      );
    } finally {
      asking.value = false;
    }
  }
  await job("verify", `Verifica porta ${target.port}`, () => api.securityVerify(id, row.id, probe));
}

type FormKind = "declare_fix" | "accept" | "false_positive" | "reopen" | "manual";
const FORMS: Record<FormKind, { title: string; label: string; required: boolean }> = {
  declare_fix: { title: "Dichiara corretto", label: "Nota (cosa hai fatto)", required: false },
  accept: { title: "Accetta il rischio", label: "Motivazione", required: true },
  false_positive: { title: "Falso positivo", label: "Motivazione", required: true },
  reopen: { title: "Riapri", label: "Nota", required: false },
  manual: { title: "Verifica manuale", label: "Motivazione (cosa hai controllato)", required: true },
};
const open = ref(false);
const form = reactive({ kind: "accept" as FormKind, finding: "", title: "", text: "", until: "", outcome: "resolved" as VerifyOutcome, error: "" });
const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);

function openForm(kind: FormKind, row: Row) {
  Object.assign(form, { kind, finding: row.id, title: row.state.title, text: "", until: day(90), outcome: "resolved", error: "" });
  open.value = true;
}

async function submit() {
  const text = form.text.trim();
  const expires = form.until ? Math.floor(new Date(`${form.until}T23:59:59`).getTime() / 1000) : 0;
  const action: RegisterAction =
    form.kind === "accept"
      ? { action: "accept", reason: text, expires }
      : form.kind === "false_positive"
        ? { action: "false_positive", reason: text }
        : form.kind === "manual"
          ? { action: "verify", verification: { method: { type: "manual", reason: text }, outcome: form.outcome }, evidence: "", note: "" }
          : { action: form.kind, note: text };
  try {
    await api.securityRegisterEvent(props.serverId, form.finding, action);
  } catch (e) {
    form.error = String(e);
    return;
  }
  open.value = false;
  await load();
}
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col text-[12px]">
    <p v-if="!all.length" class="p-3 text-muted-foreground">Registro vuoto. «Analisi sicurezza» registra i riscontri delle regole locali e ne segue lo stato.</p>
    <template v-else>
      <div class="space-y-1.5 border-b border-border p-2 text-[11px]">
        <p :class="unreconciled ? 'text-warning' : 'text-muted-foreground'">
          Dati della scansione del {{ fmt(scanned) }} ({{ age }})<template v-if="unreconciled">: non ancora analizzati, rilancia l'analisi</template>
        </p>
        <div class="flex gap-1">
          <select v-model="statusFilter" class="input" aria-label="Filtra per stato">
            <option value="">Tutti gli stati</option>
            <option v-for="(l, k) in STATUS_LABEL" :key="k" :value="k">{{ l }}</option>
          </select>
          <select v-model="sevFilter" class="input" aria-label="Filtra per gravità">
            <option value="">Tutte le gravità</option>
            <option v-for="s in SEVERITIES" :key="s" :value="s">{{ SEVERITY_INFO[s].label }}</option>
          </select>
        </div>
      </div>
      <div class="selectable border-b border-border px-3 py-1.5 text-[11px]">
        <p v-if="!reg?.cve || reg?.cve?.scanned_at !== reg?.scan?.scanned_at" class="text-warning">CVE non ancora valutate per l'ultima scansione: rilancia la scansione.</p>
        <p v-else-if="reg?.cve?.reason" class="break-words text-warning">CVE non valutate: {{ reg?.cve?.reason }}</p>
        <p v-else class="text-muted-foreground">
          Dati CVE {{ reg?.cve?.release }}, generati il {{ fmt(reg?.cve?.generated_at) }} (seq {{ reg?.cve?.seq }}). Le CVE senza correzione pubblicata compaiono solo se già sfruttate (KEV).
        </p>
        <label class="flex items-center gap-1.5"><input v-model="cveOnly" type="checkbox" /> Solo CVE</label>
      </div>
      <p v-if="err" role="alert" class="selectable border-b border-border px-3 py-1.5 text-danger">{{ err }}</p>
      <div class="min-h-0 flex-1 overflow-y-auto">
        <details v-for="r in rows" :key="r.id" class="border-b border-border px-3 py-1.5">
          <summary class="cursor-pointer list-none">
            <span class="sev-chip mr-1.5 inline-block rounded px-1 text-[9px] font-bold" :style="{ '--sc': SEVERITY_INFO[r.state.severity].color }">{{ SEVERITY_INFO[r.state.severity].short }}</span>
            <span v-if="r.state.kev" class="mr-1.5 inline-block rounded bg-danger px-1 text-[9px] font-bold text-white" title="Sfruttata attivamente (catalogo CISA KEV)">KEV</span>
            <span class="font-medium">{{ r.state.title }}</span>
            <span class="block text-[11px] text-muted-foreground">
              {{ STATUS_LABEL[r.status] }}<template v-if="r.state.waiver?.expires"> fino al {{ fmt(r.state.waiver.expires) }}</template><template v-if="r.state.fix_not_confirmed"> · correzione non confermata</template><template v-if="r.state.not_verifiable"> · non verificabile</template>
            </span>
          </summary>
          <div class="mt-1.5 space-y-1.5">
            <template v-if="r.state.cve">
              <p class="selectable break-all text-[11px]">
                <span class="text-muted-foreground">{{ r.state.cve.package }}</span>
                {{ r.state.cve.installed }} → {{ r.state.cve.fixed ?? "nessuna correzione" }} · EPSS massimo {{ (r.state.cve.epss / 10).toFixed(1) }}%
              </p>
              <ul class="selectable space-y-1 text-[11px]" :aria-label="`CVE di ${r.state.cve.package}`">
                <li v-for="c in r.state.cve.cves" :key="c.id" class="break-all">
                  <span v-if="c.kev" class="mr-1 inline-block rounded bg-danger px-1 text-[9px] font-bold text-white" title="Sfruttata attivamente (catalogo CISA KEV)">KEV</span>
                  <span class="font-medium">{{ c.id }}</span> · {{ SEVERITY_INFO[c.severity].label }} · EPSS {{ ((c.epss ?? 0) / 10).toFixed(1) }}% · {{ c.fixed ? `corretta in ${c.fixed}` : "nessuna correzione" }}
                  <span class="block text-muted-foreground">{{ cveUrl(c.id) }}</span>
                </li>
              </ul>
              <p v-if="r.state.cve.total > r.state.cve.cves.length" class="text-[11px] text-muted-foreground">
                Altre {{ r.state.cve.total - r.state.cve.cves.length }} CVE non elencate: quelle in KEV e le più gravi sono in testa.
              </p>
            </template>
            <p v-if="r.state.evidence" class="selectable break-words text-muted-foreground">{{ r.state.evidence }}</p>
            <p v-if="r.rescan" class="text-warning">La verifica dice risolto: lo stato cambia solo con una nuova scansione.</p>
            <div class="flex flex-wrap gap-1">
              <Button size="sm" variant="secondary" :disabled="!!busy || asking" @click="verify(r)">Verifica</Button>
              <Button v-if="r.rescan || !checkTarget(r.id)" size="sm" variant="secondary" :disabled="!!busy" @click="rescan">Rilancia la scansione</Button>
              <Button v-if="r.state.status === 'open'" size="sm" variant="ghost" @click="openForm('declare_fix', r)">Ho corretto</Button>
              <template v-if="r.state.status !== 'fixed'">
                <Button size="sm" variant="ghost" @click="openForm('accept', r)">Accetta</Button>
                <Button size="sm" variant="ghost" @click="openForm('false_positive', r)">Falso positivo</Button>
              </template>
              <Button v-if="r.state.status !== 'open'" size="sm" variant="ghost" @click="openForm('reopen', r)">Riapri</Button>
            </div>
            <ol class="space-y-1 border-l border-border pl-2 text-[11px]" aria-label="Storia">
              <li v-for="e in [...r.events].reverse()" :key="e.id" class="selectable break-words">
                <span class="text-muted-foreground">{{ fmt(e.at) }}</span> {{ EVENT_LABEL[e.kind] }}<template v-if="e.verification">: {{ OUTCOME_LABEL[e.verification.outcome] }} ({{ e.verification.method.type === "check" ? e.verification.method.check : `manuale: ${e.verification.method.reason}` }})</template>
                <span v-if="e.note" class="block">{{ e.note }}</span>
                <span v-if="e.evidence" class="block text-muted-foreground">{{ e.evidence }}</span>
              </li>
            </ol>
          </div>
        </details>
        <p v-if="!rows.length" class="px-3 py-3 text-muted-foreground">Nessun riscontro con questi filtri.</p>
      </div>
    </template>

    <Modal v-model:open="open" :title="FORMS[form.kind].title" :description="form.title">
      <form class="space-y-2 text-[12px]" @submit.prevent="submit">
        <label v-if="form.kind === 'manual'" class="block">
          Esito
          <select v-model="form.outcome" class="input">
            <option v-for="(l, k) in OUTCOME_LABEL" :key="k" :value="k">{{ l }}</option>
          </select>
        </label>
        <label class="block">
          {{ FORMS[form.kind].label }}
          <textarea v-model="form.text" class="input" rows="3" :required="FORMS[form.kind].required"></textarea>
        </label>
        <label v-if="form.kind === 'accept'" class="block">
          Scadenza (al massimo 12 mesi)
          <input v-model="form.until" type="date" class="input" :min="day(1)" :max="day(364)" />
        </label>
        <p v-if="form.error" role="alert" class="text-danger">{{ form.error }}</p>
        <Button type="submit" size="sm">Conferma</Button>
      </form>
    </Modal>
  </div>
</template>
