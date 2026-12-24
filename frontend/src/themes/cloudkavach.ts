import { defineTheme } from "@astryxdesign/core/theme";
import { neutralTheme } from "@astryxdesign/theme-neutral";

export const colorModes = ["dark", "light"] as const;

export const cloudkavachTheme = defineTheme({
  name: "cloudkavach",
  extends: neutralTheme,
  typography: {
    scale: { base: 14, ratio: 1.18 },
    body: {
      family: "Inter",
      fallbacks: "system-ui, -apple-system, sans-serif",
      weight: "400",
    },
    heading: {
      family: "Inter",
      fallbacks: "system-ui, -apple-system, sans-serif",
      weight: "500",
    },
    code: {
      family: "JetBrains Mono",
      fallbacks: "ui-monospace, SFMono-Regular, Menlo, monospace",
    },
  },
  radius: { base: 4, multiplier: 1 },
  motion: { tempo: 0.85, character: "crisp" },
  tokens: {
    // True-neutral graphite surfaces (dark) + crisp slate daylight (light)
    "--color-background-body": ["#f5f6f8", "#141415"],
    "--color-background-surface": ["#ffffff", "#19191b"],
    "--color-background-card": ["#ffffff", "#19191b"],
    "--color-background-popover": ["#ffffff", "#202023"],
    "--color-background-muted": ["#eceef2", "#232325"],
    "--color-background-inverted": ["#141518", "#ededed"],

    // Three disciplined text & icon roles
    "--color-text-primary": ["#141518", "#ededed"],
    "--color-text-secondary": ["#4b5058", "#a1a1a6"],
    "--color-text-disabled": ["#737882", "#6f7178"],
    "--color-icon-primary": ["#141518", "#ededed"],
    "--color-icon-secondary": ["#5c616b", "#85858b"],
    "--color-icon-disabled": ["#737882", "#6f7178"],

    // 8% hairlines and crisp control boundaries
    "--color-border": ["rgba(20, 21, 24, 0.08)", "rgba(237, 237, 237, 0.08)"],
    "--color-border-emphasized": ["rgba(20, 21, 24, 0.16)", "rgba(237, 237, 237, 0.16)"],
    "--color-border-control": ["rgba(20, 21, 24, 0.2)", "rgba(237, 237, 237, 0.18)"],
    "--color-track": ["#e2e5ea", "#2b2c30"],
    "--color-skeleton": ["#e2e5ea", "#2b2c30"],
    "--color-shadow": ["rgba(15, 23, 42, 0.06)", "rgba(0, 0, 0, 0.32)"],
    "--color-overlay-hover": ["rgba(20, 21, 24, 0.04)", "rgba(255, 255, 255, 0.05)"],
    "--color-overlay-pressed": ["rgba(20, 21, 24, 0.08)", "rgba(255, 255, 255, 0.09)"],

    // Single tactical sapphire/cyan accent (>= 4.5:1 text contrast in both modes)
    "--color-accent": ["#0369a1", "#38bdf8"],
    "--color-on-accent": ["#ffffff", "#09131c"],
    "--color-accent-muted": ["rgba(3, 105, 161, 0.11)", "rgba(56, 189, 248, 0.14)"],
    "--color-text-accent": ["#0369a1", "#7dd3fc"],
    "--color-icon-accent": ["#0369a1", "#38bdf8"],

    // Restrained semantic colors integrated with the ramp
    "--color-info": ["#0369a1", "#0284c7"],
    "--color-info-muted": ["rgba(3, 105, 161, 0.1)", "rgba(56, 189, 248, 0.13)"],
    "--color-on-info": ["#ffffff", "#ffffff"],
    "--color-text-info": ["#0369a1", "#7dd3fc"],
    "--color-on-info-muted": ["#0c4a6e", "#bae6fd"],

    "--color-success": ["#15803d", "#2ea043"],
    "--color-success-muted": ["rgba(22, 163, 74, 0.1)", "rgba(76, 195, 138, 0.13)"],
    "--color-on-success": ["#ffffff", "#ffffff"],
    "--color-text-success": ["#15803d", "#4cc38a"],
    "--color-on-success-muted": ["#14532d", "#86efac"],

    "--color-warning": ["#b45309", "#d97706"],
    "--color-warning-muted": ["rgba(217, 119, 6, 0.11)", "rgba(245, 158, 11, 0.14)"],
    "--color-on-warning": ["#ffffff", "#141415"],
    "--color-text-warning": ["#92400e", "#fbbf24"],
    "--color-on-warning-muted": ["#78350f", "#fde68a"],

    "--color-error": ["#dc2626", "#e5484d"],
    "--color-error-muted": ["rgba(220, 38, 38, 0.1)", "rgba(229, 72, 77, 0.14)"],
    "--color-on-error": ["#ffffff", "#ffffff"],
    "--color-text-error": ["#b91c1c", "#f87171"],
    "--color-on-error-muted": ["#7f1d1d", "#fecaca"],
  },
});

export default cloudkavachTheme;
