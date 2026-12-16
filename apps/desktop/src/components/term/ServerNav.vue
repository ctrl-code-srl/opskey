<script setup lang="ts">
import { FolderOpen, Network, Pencil, ShieldAlert, SquareTerminal } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { useApp } from "@/stores/app";

/** Pulsanti per passare da una vista all'altra dello stesso server (terminale, SFTP, mappa, vault). */
const props = defineProps<{ id: string; title: string; current: "ssh" | "sftp" | "map" }>();
const app = useApp();
</script>

<template>
  <Button size="sm" variant="ghost" title="Modifica nel vault" @click="app.editItem(props.id)"><Pencil /> Modifica</Button>
  <Button v-if="current !== 'ssh'" size="sm" variant="ghost" title="Terminale SSH" @click="app.openTab('ssh', props.id, props.title)"><SquareTerminal /> Terminale</Button>
  <Button v-if="current !== 'sftp'" size="sm" variant="ghost" title="SFTP" @click="app.openTab('sftp', props.id, `SFTP ${props.title}`)"><FolderOpen /> SFTP</Button>
  <template v-if="current !== 'map'">
    <Button size="sm" variant="ghost" title="Mappa dell'architettura, scansione e analisi AI" @click="app.openMap(props.id, props.title)"><Network /> Mappa</Button>
    <Button size="sm" variant="ghost" title="Analisi di sicurezza del server" @click="app.openMap(props.id, props.title, 'security')"><ShieldAlert /> Analizza</Button>
  </template>
</template>
