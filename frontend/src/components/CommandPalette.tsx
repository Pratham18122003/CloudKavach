import { useEffect, useMemo, useRef, useState } from "react";
import { Cloud, Coins, GitCompare, LayoutDashboard, Palette, Search, ShieldAlert } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { useNavigate } from "react-router-dom";
import { Kbd } from "@astryxdesign/core/Kbd";
import { PALETTES, useAppTheme } from "../context/ThemeContext";
import { CK_EASE } from "../lib/motion";

interface CommandItem {
  id: string;
  group: "Navigate" | "Filter findings" | "Theme";
  label: string;
  hint: string;
  icon: typeof LayoutDashboard;
  run: () => void;
}

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
}

export function CommandPalette({ isOpen, onClose }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { setPalette } = useAppTheme();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const items = useMemo<CommandItem[]>(() => {
    const base: CommandItem[] = [
      {
        id: "nav-dashboard",
        group: "Navigate",
        label: "Posture overview",
        hint: "Dashboard",
        icon: LayoutDashboard,
        run: () => navigate("/"),
      },
      {
        id: "nav-findings",
        group: "Navigate",
        label: "Security findings",
        hint: "All checks",
        icon: ShieldAlert,
        run: () => navigate("/findings"),
      },
      {
        id: "nav-compare",
        group: "Navigate",
        label: "Scan comparison",
        hint: "New / fixed / open",
        icon: GitCompare,
        run: () => navigate("/compare"),
      },
      {
        id: "nav-finops",
        group: "Navigate",
        label: "FinOps & cost waste",
        hint: "Savings & tags",
        icon: Coins,
        run: () => navigate("/finops"),
      },
      {
        id: "nav-accounts",
        group: "Navigate",
        label: "AWS accounts & scans",
        hint: "Targets & checks",
        icon: Cloud,
        run: () => navigate("/accounts"),
      },
      {
        id: "nav-welcome",
        group: "Navigate",
        label: "3D landing overview",
        hint: "/welcome",
        icon: LayoutDashboard,
        run: () => navigate("/welcome"),
      },
      {
        id: "filter-critical",
        group: "Filter findings",
        label: "Critical failures",
        hint: "severity=Critical",
        icon: ShieldAlert,
        run: () => navigate("/findings?severity=Critical&status_code=FAIL"),
      },
      {
        id: "filter-s3",
        group: "Filter findings",
        label: "S3 bucket findings",
        hint: "service=s3",
        icon: ShieldAlert,
        run: () => navigate("/findings?service=s3"),
      },
      {
        id: "filter-iam",
        group: "Filter findings",
        label: "IAM findings",
        hint: "service=iam",
        icon: ShieldAlert,
        run: () => navigate("/findings?service=iam"),
      },
      ...PALETTES.map((p) => ({
        id: `theme-${p.id}`,
        group: "Theme" as const,
        label: `Switch theme to ${p.label}`,
        hint: p.tagline,
        icon: Palette,
        run: () => setPalette(p.id),
      })),
    ];

    const q = query.trim().toLowerCase();
    if (!q) return base;
    const filtered = base.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.hint.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q)
    );
    return [
      {
        id: "search-findings-query",
        group: "Filter findings",
        label: `Search findings for "${query.trim()}"`,
        hint: "Enter",
        icon: Search,
        run: () => navigate(`/findings?q=${encodeURIComponent(query.trim())}`),
      },
      ...filtered,
    ];
  }, [navigate, query, setPalette]);

  useEffect(() => {
    if (!isOpen) return;
    setQuery("");
    setActiveIndex(0);
    const id = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(id);
  }, [isOpen]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((prev) => (items.length ? (prev + 1) % items.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((prev) => (items.length ? (prev - 1 + items.length) % items.length : 0));
      } else if (e.key === "Enter" && items[activeIndex]) {
        e.preventDefault();
        items[activeIndex].run();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeIndex, isOpen, items, onClose]);

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] px-4">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14, ease: CK_EASE }}
            onClick={onClose}
            className="fixed inset-0 bg-black/55"
            aria-hidden="true"
          />

          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label="Command palette"
            initial={{ opacity: 0, y: 8, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 6, scale: 0.98 }}
            transition={{ duration: 0.18, ease: CK_EASE }}
            className="relative w-full max-w-lg rounded-[14px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] overflow-hidden"
            style={{ boxShadow: "0 16px 40px rgba(0, 0, 0, 0.36)" }}
          >
            <div className="flex items-center gap-3 px-4 py-3 border-b border-[var(--color-border)]">
              <Search
                size={16}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)] shrink-0"
                aria-hidden="true"
              />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to view, filter findings, or switch theme"
                className="w-full bg-transparent text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-disabled)] focus:outline-none"
              />
              <Kbd keys="Esc" />
            </div>

            <div className="max-h-80 overflow-y-auto p-1.5 space-y-0.5">
              {items.map((item, idx) => {
                const Icon = item.icon;
                const active = idx === activeIndex;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.run();
                      onClose();
                    }}
                    className={`w-full flex items-center justify-between gap-3 rounded-[8px] px-3 py-2 text-left transition-colors cursor-pointer ${
                      active
                        ? "bg-[var(--color-background-muted)] text-[var(--color-text-primary)]"
                        : "text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        size={16}
                        strokeWidth={1.5}
                        className={
                          active
                            ? "text-[var(--color-accent)] shrink-0"
                            : "text-[var(--color-icon-secondary)] shrink-0"
                        }
                        aria-hidden="true"
                      />
                      <span className="text-sm truncate">{item.label}</span>
                    </span>
                    <span className="font-mono text-xs text-[var(--color-text-secondary)] shrink-0">
                      {item.hint}
                    </span>
                  </button>
                );
              })}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
