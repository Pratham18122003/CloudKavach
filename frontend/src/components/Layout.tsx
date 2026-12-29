import { useEffect, useState, type ComponentProps } from "react";
import { Cloud, Coins, GitCompare, LayoutDashboard, LogOut, Search, ShieldAlert } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { Link as RouterLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { AppShell } from "@astryxdesign/core/AppShell";
import { Button } from "@astryxdesign/core/Button";
import { Kbd } from "@astryxdesign/core/Kbd";
import { SideNav, SideNavItem, SideNavSection } from "@astryxdesign/core/SideNav";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { TopNav, TopNavHeading } from "@astryxdesign/core/TopNav";
import { useAuth } from "../context/AuthContext";
import { CK_EASE } from "../lib/motion";
import { CommandPalette } from "./CommandPalette";
import { KavachLogo } from "./KavachLogo";
import { ThemeSwitcher } from "./ThemeSwitcher";

const AUDIT_NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/findings", label: "Findings", icon: ShieldAlert, end: false },
  { to: "/compare", label: "Scan compare", icon: GitCompare, end: false },
  { to: "/finops", label: "FinOps & waste", icon: Coins, end: false },
];

const ENV_NAV = [{ to: "/accounts", label: "AWS accounts", icon: Cloud, end: false }];

function RouterAnchor({
  href,
  ...rest
}: Omit<ComponentProps<typeof RouterLink>, "to"> & { href?: string }) {
  return <RouterLink to={href ?? "/"} {...rest} />;
}

export function Layout() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [commandOpen, setCommandOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const allNav = [...AUDIT_NAV, ...ENV_NAV];
  const currentNav =
    allNav.find((item) =>
      item.end ? location.pathname === item.to : location.pathname.startsWith(item.to)
    ) ?? AUDIT_NAV[0];

  const initials = (user?.full_name || user?.email || "CK")
    .split(" ")
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  return (
    <div className="ck-shell min-h-screen">
      <CommandPalette isOpen={commandOpen} onClose={() => setCommandOpen(false)} />

      <AppShell
        height="fill"
        variant="elevated"
        contentPadding={0}
        topNav={
          <TopNav
            label="Console header"
            heading={
              <TopNavHeading
                heading="CloudKavach"
                headingHref="/"
                as={RouterAnchor}
                logo={<KavachLogo size={26} />}
              />
            }
            startContent={
              <div className="hidden md:flex items-center gap-3 pl-2">
                <span className="text-[var(--color-border-emphasized)]" aria-hidden="true">
                  /
                </span>
                <Text size="sm" weight="medium" color="primary">
                  {currentNav.label}
                </Text>
                <span className="inline-flex items-center gap-2 rounded-[6px] border border-[var(--color-border)] bg-[var(--color-background-muted)] px-2.5 py-0.5 text-xs text-[var(--color-text-secondary)]">
                  <StatusDot variant="success" label="Read-only guard active" />
                  <span>Read-only guard</span>
                </span>
              </div>
            }
            endContent={
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setCommandOpen(true)}
                  className="hidden sm:inline-flex items-center justify-between gap-4 w-56 rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] px-3 py-1.5 text-xs text-[var(--color-text-secondary)] hover:border-[var(--color-border-emphasized)] hover:text-[var(--color-text-primary)] transition-colors cursor-pointer"
                >
                  <span className="inline-flex items-center gap-2">
                    <Search size={14} strokeWidth={1.5} aria-hidden="true" />
                    <span>Quick jump</span>
                  </span>
                  <Kbd keys="Ctrl K" />
                </button>

                <ThemeSwitcher />

                <div className="md:hidden">
                  <Button
                    label="Sign out"
                    variant="ghost"
                    size="sm"
                    icon={<LogOut size={16} strokeWidth={1.5} />}
                    onClick={logout}
                  />
                </div>
              </div>
            }
          />
        }
        sideNav={
          <SideNav
            collapsible={{ hasButton: true, buttonLabel: "Toggle navigation rail" }}
            footer={
              <div className="flex flex-col gap-3 pt-3 border-t border-[var(--color-border)]">
                <div className="rounded-[10px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-2.5 flex items-center gap-2.5">
                  <div className="h-8 w-8 rounded-[6px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)] flex items-center justify-center font-mono text-xs font-medium text-[var(--color-text-primary)] shrink-0">
                    {initials}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-[var(--color-text-primary)] truncate">
                      {user?.full_name || "Security analyst"}
                    </div>
                    <div className="text-xs text-[var(--color-text-secondary)] truncate">
                      {user?.email}
                    </div>
                  </div>
                </div>
                <Button
                  label="Sign out"
                  variant="secondary"
                  size="sm"
                  width="100%"
                  icon={<LogOut size={15} strokeWidth={1.5} />}
                  onClick={logout}
                />
              </div>
            }
          >
            <SideNavSection title="Navigation">
              {AUDIT_NAV.map(({ to, label, icon: Icon, end }) => {
                const isSelected = end
                  ? location.pathname === to
                  : location.pathname.startsWith(to);
                return (
                  <SideNavItem
                    key={to}
                    label={label}
                    href={to}
                    isSelected={isSelected}
                    icon={<Icon size={16} strokeWidth={1.5} />}
                    onClick={(e) => {
                      e.preventDefault();
                      navigate(to);
                    }}
                  />
                );
              })}
            </SideNavSection>

            <SideNavSection title="Infrastructure">
              {ENV_NAV.map(({ to, label, icon: Icon }) => {
                const isSelected = location.pathname.startsWith(to);
                return (
                  <SideNavItem
                    key={to}
                    label={label}
                    href={to}
                    isSelected={isSelected}
                    icon={<Icon size={16} strokeWidth={1.5} />}
                    onClick={(e) => {
                      e.preventDefault();
                      navigate(to);
                    }}
                  />
                );
              })}
            </SideNavSection>
          </SideNav>
        }
      >
        <div className="max-w-[1440px] w-full mx-auto px-4 sm:px-6 lg:px-8 py-6">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={location.pathname}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.2, ease: CK_EASE }}
            >
              <Outlet />
            </motion.div>
          </AnimatePresence>
        </div>
      </AppShell>
    </div>
  );
}
