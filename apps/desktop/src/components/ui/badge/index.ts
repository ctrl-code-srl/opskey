import type { VariantProps } from "class-variance-authority";
import { cva } from "class-variance-authority";

export { default as Badge } from "./Badge.vue";

/** Chip di stato a pillola (brief §2: chip colorati per lo stato). */
export const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-full px-2.5 h-6 text-[11px] font-medium font-mono uppercase tracking-wider whitespace-nowrap",
  {
    variants: {
      variant: {
        active: "bg-lime-soft text-lime",
        paused: "bg-surface-3 text-idle",
        info: "bg-blue-soft text-blue",
        warning: "bg-warning/15 text-warning",
        private: "bg-private/15 text-private",
      },
    },
    defaultVariants: { variant: "info" },
  },
);

export type BadgeVariants = VariantProps<typeof badgeVariants>;
