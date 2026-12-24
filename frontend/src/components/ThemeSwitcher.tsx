import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, Palette } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { PALETTES, useAppTheme, type PaletteId } from "../context/ThemeContext";

export function ThemeSwitcher({ variant = "popover" }: { variant?: "popover" | "pills" }) {
  const { palette, paletteMeta, setPalette } = useAppTheme();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  if (variant === "pills") {
    return (
      <div className="flex flex-wrap gap-2" role="group" aria-label="Workspace theme selector">
        {PALETTES.map((item) => {
          const active = palette === item.id;
          return (
            <motion.button
              key={item.id}
              type="button"
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.97 }}
              onClick={() => setPalette(item.id as PaletteId)}
              aria-pressed={active}
              className={`relative inline-flex items-center gap-2 rounded-[10px] border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                active
                  ? "border-[var(--ck-border-glow)] bg-[var(--color-accent-muted)] text-[var(--color-text-primary)]"
                  : "border-[var(--color-border)] bg-[var(--color-background-surface)] text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] hover:border-[var(--color-border-emphasized)]"
              }`}
            >
              <span
                className="h-2.5 w-2.5 rounded-full shrink-0"
                style={{
                  background: `linear-gradient(135deg, ${item.primarySwatch}, ${item.secondarySwatch})`,
                }}
                aria-hidden="true"
              />
              <span>{item.label}</span>
            </motion.button>
          );
        })}
      </div>
    );
  }

  return (
    <div ref={containerRef} className="relative">
      <motion.button
        type="button"
        whileTap={{ scale: 0.98 }}
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-label="Switch color theme"
        className="inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-surface)] px-3 py-1.5 text-xs font-medium text-[var(--color-text-primary)] hover:border-[var(--ck-border-glow)] transition-colors cursor-pointer"
      >
        <span
          className="h-3 w-3 rounded-full shrink-0"
          style={{
            background: `linear-gradient(135deg, ${paletteMeta.primarySwatch}, ${paletteMeta.secondarySwatch})`,
          }}
          aria-hidden="true"
        />
        <Palette size={14} strokeWidth={1.6} className="text-[var(--color-icon-secondary)] hidden sm:inline" aria-hidden="true" />
        <span className="hidden sm:inline">{paletteMeta.label}</span>
        <ChevronDown
          size={14}
          strokeWidth={1.6}
          className={`text-[var(--color-icon-secondary)] transition-transform duration-200 ${
            open ? "rotate-180" : ""
          }`}
          aria-hidden="true"
        />
      </motion.button>

      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: 6, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 4, scale: 0.96 }}
            transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
            role="listbox"
            aria-label="Available themes"
            className="absolute right-0 mt-2 w-68 rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] p-2 shadow-2xl z-50"
          >
            <div className="px-2.5 py-1.5 text-[11px] font-medium text-[var(--color-text-secondary)]">
              Workspace theme
            </div>
            <div className="space-y-1">
              {PALETTES.map((item) => {
                const active = palette === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => {
                      setPalette(item.id as PaletteId);
                      setOpen(false);
                    }}
                    className={`w-full flex items-center justify-between gap-2.5 rounded-[8px] px-2.5 py-2 text-left transition-colors cursor-pointer ${
                      active
                        ? "bg-[var(--color-accent-muted)] text-[var(--color-text-primary)]"
                        : "hover:bg-[var(--color-overlay-hover)] text-[var(--color-text-primary)]"
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span
                        className="h-4 w-4 rounded-full shrink-0"
                        style={{
                          background: `linear-gradient(135deg, ${item.primarySwatch}, ${item.secondarySwatch})`,
                        }}
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <div className="text-xs font-medium truncate">{item.label}</div>
                        <div className="text-[11px] text-[var(--color-text-secondary)] truncate">
                          {item.mode === "dark" ? "Dark" : "Light"} · {item.tagline}
                        </div>
                      </div>
                    </div>
                    {active && <Check size={14} strokeWidth={2} className="shrink-0 text-[var(--color-accent)]" />}
                  </button>
                );
              })}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
