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
    "--color-background-body": ["#f5f6f8", "#141415"],
    "--color-background-surface": ["#ffffff", "#19191b"],
    "--color-background-card": ["#ffffff", "#19191b"],
    "--color-background-popover": ["#ffffff", "#202023"],
    "--color-background-muted": ["#eceef2", "#232325"],
    "--color-background-inverted": ["#141518", "#ededed"],

    // Three disciplined text & icon roles
    "--color-text-primary": ["#171717", "#ededed"],
    "--color-text-secondary": ["#525252", "#a1a1a6"],
    "--color-text-disabled": ["#737373", "#85858b"],
    "--color-icon-primary": ["#171717", "#ededed"],
    "--color-icon-secondary": ["#525252", "#85858b"],
    "--color-icon-disabled": ["#737373", "#6f7178"],

    // 8% hairlines and crisp control boundaries
    "--color-border": ["rgba(23, 23, 23, 0.08)", "rgba(237, 237, 237, 0.08)"],
    "--color-border-emphasized": ["rgba(23, 23, 23, 0.16)", "rgba(237, 237, 237, 0.16)"],
    "--color-border-control": ["rgba(23, 23, 23, 0.18)", "rgba(237, 237, 237, 0.18)"],
    "--color-track": ["#e4e4e7", "#27272a"],
    "--color-skeleton": ["#e4e4e7", "#27272a"],
    "--color-shadow": ["rgba(0, 0, 0, 0.05)", "rgba(0, 0, 0, 0.28)"],
    "--color-overlay-hover": ["rgba(23, 23, 23, 0.04)", "rgba(255, 255, 255, 0.04)"],
    "--color-overlay-pressed": ["rgba(23, 23, 23, 0.08)", "rgba(255, 255, 255, 0.08)"],

    // Single tactical sky/cyan accent (>= 4.5:1 contrast)
    "--color-accent": ["#0369a1", "#38bdf8"],
    "--color-on-accent": ["#ffffff", "#09131c"],
    "--color-accent-muted": ["rgba(3, 105, 161, 0.1)", "rgba(56, 189, 248, 0.13)"],
    "--color-text-accent": ["#0369a1", "#7dd3fc"],
    "--color-icon-accent": ["#0369a1", "#38bdf8"],

    // Restrained semantic colors integrated with the ramp
    "--color-info": ["#0369a1", "#0284c7"],
    "--color-info-muted": ["rgba(3, 105, 161, 0.1)", "rgba(56, 189, 248, 0.12)"],
    "--color-on-info": ["#ffffff", "#ffffff"],
    "--color-text-info": ["#0369a1", "#7dd3fc"],
    "--color-on-info-muted": ["#0c4a6e", "#bae6fd"],

    "--color-success": ["#16a34a", "#4cc38a"],
    "--color-success-muted": ["rgba(22, 163, 74, 0.1)", "rgba(76, 195, 138, 0.13)"],
    "--color-on-success": ["#ffffff", "#0d1f16"],
    "--color-text-success": ["#15803d", "#4cc38a"],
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
