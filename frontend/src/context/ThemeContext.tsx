import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Theme } from "@astryxdesign/core/theme";
import { cloudkavachTheme } from "../themes/cloudkavach.js";

export type PaletteId = "obsidian" | "sentinel" | "emerald" | "daylight";
export type ColorMode = "dark" | "light";

export interface PaletteMeta {
  id: PaletteId;
  label: string;
  tagline: string;
  mode: ColorMode;
  primarySwatch: string;
  secondarySwatch: string;
}

export const PALETTES: PaletteMeta[] = [
  {
    id: "obsidian",
    label: "Obsidian Cyan",
    tagline: "Carbon slate & electric cyan",
    mode: "dark",
    primarySwatch: "#22d3ee",
    secondarySwatch: "#10b981",
  },
  {
    id: "sentinel",
    label: "Sentinel Indigo",
    tagline: "Deep midnight & cyber indigo",
    mode: "dark",
    primarySwatch: "#818cf8",
    secondarySwatch: "#38bdf8",
  },
  {
    id: "emerald",
    label: "Matrix Emerald",
    tagline: "Stealth pine & tactical mint",
    mode: "dark",
    primarySwatch: "#34d399",
    secondarySwatch: "#2dd4bf",
  },
  {
    id: "daylight",
    label: "Audit Daylight",
    tagline: "Crisp alabaster & sapphire",
    mode: "light",
    primarySwatch: "#0284c7",
    secondarySwatch: "#059669",
  },
];

const PALETTE_STORAGE_KEY = "cloudkavach_palette_v4";

interface ThemeContextValue {
  palette: PaletteId;
  paletteMeta: PaletteMeta;
  mode: ColorMode;
  setPalette: (next: PaletteId) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function resolveInitialPalette(): PaletteId {
  const saved = localStorage.getItem(PALETTE_STORAGE_KEY);
  if (saved && PALETTES.some((p) => p.id === saved)) {
    return saved as PaletteId;
  }
  return "obsidian";
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [palette, setPaletteState] = useState<PaletteId>(resolveInitialPalette);
  const paletteMeta = PALETTES.find((p) => p.id === palette) ?? PALETTES[0];
  const mode = paletteMeta.mode;

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", mode);
    document.documentElement.setAttribute("data-ck-palette", palette);
    localStorage.setItem(PALETTE_STORAGE_KEY, palette);
  }, [palette, mode]);

  const setPalette = (next: PaletteId) => setPaletteState(next);

  return (
    <ThemeContext.Provider value={{ palette, paletteMeta, mode, setPalette }}>
      <Theme theme={cloudkavachTheme} mode={mode}>
        {children}
      </Theme>
    </ThemeContext.Provider>
  );
}

export function useAppTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error("useAppTheme must be used inside ThemeProvider");
  }
  return ctx;
}
