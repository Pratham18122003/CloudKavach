import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Theme } from "@astryxdesign/core/theme";
import { cloudkavachTheme } from "../themes/cloudkavach.js";

export type PaletteId = "graphite" | "ink" | "daylight";
export type ColorMode = "dark" | "light";

export interface PaletteMeta {
  id: PaletteId;
  label: string;
  tagline: string;
  mode: ColorMode;
  swatch: string;
}

export const PALETTES: PaletteMeta[] = [
  {
    id: "graphite",
    label: "Graphite",
    tagline: "Neutral charcoal & sky signal",
    mode: "dark",
    swatch: "#38bdf8",
  },
  {
    id: "ink",
    label: "Night Shift",
    tagline: "Deep slate & calibrated teal",
    mode: "dark",
    swatch: "#2dd4bf",
  },
  {
    id: "daylight",
    label: "Daylight",
    tagline: "Paper neutral & cobalt ink",
    mode: "light",
    swatch: "#0369a1",
  },
];

const PALETTE_STORAGE_KEY = "cloudkavach_palette_v5";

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
  return "graphite";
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
