import { createApp } from "vue";
import { createPinia } from "pinia";
import { getCurrentWindow } from "@tauri-apps/api/window";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "@xterm/xterm/css/xterm.css";
import "./styles/theme.css";
import App from "./App.vue";
import DetachedTerm from "./components/term/DetachedTerm.vue";

// le finestre `term-*` mostrano solo una scheda terminale staccata dalla principale
const root = getCurrentWindow().label.startsWith("term-") ? DetachedTerm : App;
createApp(root).use(createPinia()).mount("#app");
