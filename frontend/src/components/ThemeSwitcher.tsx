import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { PALETTES, useAppTheme, type PaletteId } from "../context/ThemeContext";
import { CK_EASE } from "../lib/motion";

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
      <div className="inline-flex flex-wrap gap-2" role="group" aria-label="Workspace theme">
        {PALETTES.map((item) => {
          const active = palette === item.id;
          return (
            <motion.button
              key={item.id}
              type="button"
              whileTap={{ scale: 0.98 }}
              transition={{ duration: 0.14, ease: CK_EASE }}
              onClick={() => setPalette(item.id as PaletteId)}
              aria-pressed={active}
              className={`relative inline-flex items-center gap-2 rounded-[8px] border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                active
                  ? "border-[var(--color-border-emphasized)] bg-[var(--color-background-muted)] text-[var(--color-text-primary)]"
                  : "border-[var(--color-border)] bg-[var(--color-background-surface)] text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] hover:border-[var(--color-border-emphasized)]"
              }`}
            >
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: item.swatch }}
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
        transition={{ duration: 0.14, ease: CK_EASE }}
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-label="Switch workspace theme"
        className="inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-surface)] px-3 py-1.5 text-xs font-medium text-[var(--color-text-primary)] hover:border-[var(--color-border-emphasized)] transition-colors cursor-pointer"
      >
        <span
          className="h-2 w-2 rounded-full shrink-0"
          style={{ backgroundColor: paletteMeta.swatch }}
          aria-hidden="true"
        />
        <span className="hidden sm:inline">{paletteMeta.label}</span>
        <ChevronDown
          size={14}
          strokeWidth={1.5}
          className={`text-[var(--color-icon-secondary)] transition-transform duration-150 ${
            open ? "rotate-180" : ""
          }`}
          aria-hidden="true"
        />
      </motion.button>

      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 4 }}
            transition={{ duration: 0.16, ease: CK_EASE }}
            role="listbox"
            aria-label="Available themes"
            className="absolute right-0 mt-2 w-60 rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] p-1.5 z-50"
            style={{ boxShadow: "0 8px 24px rgba(0, 0, 0, 0.22)" }}
          >
            <div className="px-2.5 py-1.5 text-xs font-medium text-[var(--color-text-secondary)]">
              Appearance
            </div>
            <div className="space-y-0.5">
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
                        ? "bg-[var(--color-background-muted)] text-[var(--color-text-primary)]"
                        : "text-[var(--color-text-secondary)] hover:bg-[var(--color-overlay-hover)] hover:text-[var(--color-text-primary)]"
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <span
                        className="h-2.5 w-2.5 rounded-full shrink-0"
                        style={{ backgroundColor: item.swatch }}
                        aria-hidden="true"
                      />
                      <span className="min-w-0">
                        <span className="block text-xs font-medium text-[var(--color-text-primary)]">
                          {item.label}
                        </span>
                        <span className="block text-[11px] text-[var(--color-text-secondary)] truncate">
                          {item.tagline}
                        </span>
                      </span>
                    </span>
                    {active && (
                      <Check
                        size={14}
                        strokeWidth={1.6}
                        className="text-[var(--color-accent)] shrink-0"
                        aria-hidden="true"
                      />
                    )}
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
