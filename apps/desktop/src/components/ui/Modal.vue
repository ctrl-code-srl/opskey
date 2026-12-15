<script setup lang="ts">
import { X } from "lucide-vue-next";
import { DialogClose, DialogContent, DialogDescription, DialogOverlay, DialogPortal, DialogRoot, DialogTitle } from "reka-ui";
import { Button } from "@/components/ui/button";

/**
 * Finestra modale (reka-ui Dialog: focus intrappolato, Esc per chiudere,
 * titolo e descrizione accessibili). Usata dai moduli dei dati manuali.
 */
defineProps<{ title: string; description?: string; wide?: boolean }>();
const open = defineModel<boolean>("open", { required: true });
</script>

<template>
  <DialogRoot v-model:open="open">
    <DialogPortal>
      <DialogOverlay class="fixed inset-0 z-50 bg-black/50 backdrop-blur-[2px]" />
      <DialogContent
        :class="[
          'fixed top-1/2 left-1/2 z-50 flex max-h-[calc(100vh-2rem)] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-[var(--radius-card)] border border-border bg-card text-card-foreground shadow-2xl outline-none',
          wide ? 'max-w-[720px]' : 'max-w-[480px]',
        ]"
      >
        <header class="flex shrink-0 items-start gap-2 px-5 pt-4 pb-2">
          <div class="min-w-0 flex-1">
            <DialogTitle class="text-[15px] font-semibold">{{ title }}</DialogTitle>
            <DialogDescription v-if="description" class="mt-0.5 text-[12px] text-muted-foreground">
              {{ description }}
            </DialogDescription>
          </div>
          <DialogClose as-child>
            <Button variant="ghost" size="icon-xs" title="Chiudi"><X /></Button>
          </DialogClose>
        </header>
        <div class="min-h-0 flex-1 overflow-y-auto px-5 pb-5">
          <slot />
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
