import { createApp } from "vue";
import { createPinia } from "pinia";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "@xterm/xterm/css/xterm.css";
import "./styles/theme.css";
import App from "./App.vue";

createApp(App).use(createPinia()).mount("#app");
