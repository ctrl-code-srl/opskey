import { TaskItem, TaskList } from "@tiptap/extension-list";
import Image from "@tiptap/extension-image";
import { TableKit } from "@tiptap/extension-table";
import { Markdown } from "@tiptap/markdown";
import StarterKit from "@tiptap/starter-kit";

/** Estensioni dell'editor documenti: ogni nodo deve avere un equivalente Markdown, altrimenti va perso al salvataggio. */
export const docExtensions = () => [
  StarterKit.configure({
    underline: false, // non esiste in Markdown
    trailingNode: false, // aggiungerebbe un paragrafo al primo click e segnerebbe la voce come modificata
    link: { openOnClick: false, autolink: false, linkOnPaste: false },
  }),
  TaskList,
  TaskItem.configure({ nested: true }),
  TableKit, // solo per non perdere le tabelle esistenti
  Image,
  Markdown,
];
