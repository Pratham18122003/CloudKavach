import { defineTheme } from "@astryxdesign/core/theme";
import { neutralTheme } from "@astryxdesign/theme-neutral";

export const colorModes = ["dark", "light"] as const;

export const cloudkavachTheme = defineTheme({
  name: "cloudkavach",
  extends: neutralTheme,
  typography: {
    scale: { base: 14, ratio: 1.18 },
    body: {
      family: "IBM Plex Sans",
      fallbacks: "system-ui, -apple-system, sans-serif",
      weight: "400",
    },
    heading: {
      family: "IBM Plex Sans",
      fallbacks: "system-ui, -apple-system, sans-serif",
      weight: "500",
    },
    code: {
      family: "IBM Plex Mono",
      fallbacks: "ui-monospace, SFMono-Regular, Menlo, monospace",
    },
  },
  radius: { base: 4, multiplier: 1 },
  motion: { tempo: 0.9, character: "crisp" },
  tokens: {
    // True-neutral graphite surfaces (dark) + crisp paper slate (light)
    "--color-background-body": ["#f5f6f8", "#121315"],
    "--color-background-surface": ["#ffffff", "#18191c"],
    "--color-background-card": ["#ffffff", "#18191c"],
    "--color-background-popover": ["#ffffff", "#1f2125"],
    "--color-background-muted": ["#eceef2", "#222429"],
    "--color-background-inverted": ["#141518", "#ededed"],

    // Three disciplined text & icon roles (WCAG AA >= 4.5:1 on surfaces)
    "--color-text-primary": ["#171717", "#ededef"],
    "--color-text-secondary": ["#4b5058", "#a7acb6"],
    "--color-text-disabled": ["#5c616d", "#8d92a0"],
    "--color-icon-primary": ["#171717", "#ededef"],
    "--color-icon-secondary": ["#4b5058", "#9499a6"],
    "--color-icon-disabled": ["#5c616d", "#7b808d"],

    // 8% hairlines and crisp control boundaries
    "--color-border": ["rgba(23, 23, 23, 0.08)", "rgba(237, 237, 239, 0.08)"],
    "--color-border-emphasized": ["rgba(23, 23, 23, 0.16)", "rgba(237, 237, 239, 0.16)"],
    "--color-border-control": ["rgba(23, 23, 23, 0.18)", "rgba(237, 237, 239, 0.18)"],
    "--color-track": ["#e4e4e7", "#26282e"],
    "--color-skeleton": ["#e4e4e7", "#26282e"],
    "--color-shadow": ["rgba(0, 0, 0, 0.05)", "rgba(0, 0, 0, 0.32)"],
    "--color-overlay-hover": ["rgba(23, 23, 23, 0.04)", "rgba(255, 255, 255, 0.04)"],
    "--color-overlay-pressed": ["rgba(23, 23, 23, 0.08)", "rgba(255, 255, 255, 0.08)"],

    // Calibrated sky/emerald security accent
    "--color-accent": ["#0369a1", "#38bdf8"],
    "--color-on-accent": ["#ffffff", "#08121a"],
    "--color-accent-muted": ["rgba(3, 105, 161, 0.1)", "rgba(56, 189, 248, 0.13)"],
    "--color-text-accent": ["#0369a1", "#7dd3fc"],
    "--color-icon-accent": ["#0369a1", "#38bdf8"],

    // Restrained semantic colors integrated with the ramp
    "--color-info": ["#0369a1", "#0284c7"],
    "--color-info-muted": ["rgba(3, 105, 161, 0.1)", "rgba(56, 189, 248, 0.12)"],
    "--color-on-info": ["#ffffff", "#ffffff"],
    "--color-text-info": ["#0369a1", "#7dd3fc"],
    "--color-on-info-muted": ["#0c4a6e", "#bae6fd"],

    "--color-success": ["#16a34a", "#10b981"],
    "--color-success-muted": ["rgba(22, 163, 74, 0.1)", "rgba(16, 185, 129, 0.13)"],
    "--color-on-success": ["#ffffff", "#051912"],
    "--color-text-success": ["#15803d", "#34d399"],
    "--color-on-success-muted": ["#14532d", "#86efac"],

    "--color-warning": ["#b45309", "#d97706"],
    "--color-warning-muted": ["rgba(217, 119, 6, 0.1)", "rgba(245, 158, 11, 0.13)"],
    "--color-on-warning": ["#ffffff", "#141415"],
    "--color-text-warning": ["#92400e", "#fbbf24"],
    "--color-on-warning-muted": ["#78350f", "#fde68a"],

    "--color-error": ["#dc2626", "#e5484d"],
    "--color-error-muted": ["rgba(220, 38, 38, 0.1)", "rgba(229, 72, 77, 0.14)"],
    "--color-on-error": ["#ffffff", "#ffffff"],
    "--color-text-error": ["#dc2626", "#f87171"],
    "--color-on-error-muted": ["#7f1d1d", "#fecaca"],
  },
});

export default cloudkavachTheme;
