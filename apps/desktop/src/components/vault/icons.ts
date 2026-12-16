import { Boxes, FileLock, FileText, KeyRound, Server, UserRound } from "lucide-vue-next";
import type { ItemKind } from "@/lib/api";

export const KINDS: { kind: ItemKind; label: string; icon: typeof KeyRound }[] = [
  { kind: "credential", label: "Credenziale", icon: UserRound },
  { kind: "ssh_key", label: "Chiave SSH", icon: KeyRound },
  { kind: "server", label: "Server", icon: Server },
  { kind: "document", label: "Documento", icon: FileText },
  { kind: "kubeconfig", label: "Kubeconfig", icon: Boxes },
  { kind: "file", label: "File", icon: FileLock },
];
export const kindInfo = (k: ItemKind) => KINDS.find((x) => x.kind === k)!;
