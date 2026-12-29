import { useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Coins,
  FileSpreadsheet,
  GitCompare,
  Layers,
  Lock,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  AnimatePresence,
  motion,
  useReducedMotion,
  useScroll,
  useTransform,
} from "framer-motion";
import { useNavigate } from "react-router-dom";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { AnimatedNumber } from "../components/AnimatedNumber";
import { KavachLogo } from "../components/KavachLogo";
import { ScoreRing } from "../components/ScoreRing";
import { ThemeSwitcher } from "../components/ThemeSwitcher";
import { Tilt3D } from "../components/Tilt3D";
import { useAuth } from "../context/AuthContext";
import { CK_EASE } from "../lib/motion";

type HeroTabId = "posture" | "finops" | "checks";

interface HeroTelemetryTab {
  id: HeroTabId;
  label: string;
  ringLabel: string;
  score: number;
  passedWeight: number;
  failedWeight: number;
  finopsMonthly: number;
  tagCompliance: number;
  subtitle: string;
  bars: { label: string; value: number; max: number; color: string }[];
  rows: { id: string; tag: string; status: string; color: string }[];
}

const HERO_TABS: HeroTelemetryTab[] = [
  {
    id: "posture",
    label: "Posture index",
    ringLabel: "Posture index",
    score: 84.6,
    passedWeight: 132,
    failedWeight: 24,
    finopsMonthly: 245.05,
    tagCompliance: 57.1,
    subtitle: "Prowler OCSF · Weights 10 / 6 / 3 / 1",
    bars: [
      { label: "Critical", value: 1, max: 4, color: "#e5484d" },
      { label: "High", value: 2, max: 4, color: "#d97706" },
      { label: "Medium", value: 3, max: 4, color: "#f59e0b" },
      { label: "Low", value: 1, max: 4, color: "#38bdf8" },
    ],
    rows: [
      { id: "s3_bucket_level_public_access_block", tag: "s3 · us-east-1", status: "FAIL", color: "#e5484d" },
      { id: "iam_root_hardware_mfa_enabled", tag: "iam · global", status: "PASS", color: "#10b981" },
      { id: "cloudtrail_multi_region_enabled", tag: "cloudtrail", status: "PASS", color: "#10b981" },
    ],
  },
  {
    id: "finops",
    label: "FinOps waste",
    ringLabel: "Tag compliance",
    score: 57.1,
    passedWeight: 8,
    failedWeight: 6,
    finopsMonthly: 245.05,
    tagCompliance: 57.1,
    subtitle: "Multi-region heuristic audit · 14 assets",
    bars: [
      { label: "Idle EC2", value: 112, max: 120, color: "#f59e0b" },
      { label: "Unattached", value: 60, max: 120, color: "#e5484d" },
      { label: "Snapshots", value: 51, max: 120, color: "#38bdf8" },
      { label: "gp2 → gp3", value: 22, max: 120, color: "#10b981" },
    ],
    rows: [
      { id: "finops_ec2_idle_instance (m5.large)", tag: "1.8% CPU", status: "~$35/mo", color: "#f59e0b" },
      { id: "finops_ebs_unattached_volume (400 GiB)", tag: "us-west-2", status: "~$40/mo", color: "#e5484d" },
      { id: "finops_ebs_gp2_migration (600 GiB)", tag: "ap-south-1", status: "~$12/mo", color: "#10b981" },
    ],
  },
  {
    id: "checks",
    label: "Custom & drift",
    ringLabel: "Custom posture",
    score: 91.2,
    passedWeight: 156,
    failedWeight: 15,
    finopsMonthly: 185.4,
    tagCompliance: 85.7,
    subtitle: "3 custom Prowler controls + diff check",
    bars: [
      { label: "New", value: 1, max: 4, color: "#e5484d" },
      { label: "Fixed", value: 3, max: 4, color: "#10b981" },
      { label: "Still open", value: 1, max: 4, color: "#d97706" },
      { label: "Custom", value: 3, max: 4, color: "#38bdf8" },
    ],
    rows: [
      { id: "sqs_queue_policy_https_enforced", tag: "custom · sqs", status: "FAIL", color: "#d97706" },
      { id: "sns_topic_policy_https_enforced", tag: "custom · sns", status: "PASS", color: "#10b981" },
      { id: "awslambda_function_reserved_concurrency", tag: "custom · lambda", status: "PASS", color: "#10b981" },
    ],
  },
];

interface ArchLayer {
  index: string;
  title: string;
  subtitle: string;
  command: string;
  bullets: string[];
}

const ARCH_LAYERS: ArchLayer[] = [
  {
    index: "01",
    title: "Read-only STS & Terraform IAM",
    subtitle: "Least-privilege AssumeRole with ExternalId and zero stored AWS keys",
    command: "terraform plan -detailed-exitcode -input=false",
    bullets: [
      "Strict read-only IAM policy template in infra/terraform/",
      "STS GetCallerIdentity target validation before queueing scans",
      "Non-interactive drift check script catches out-of-band IAM changes",
    ],
  },
  {
    index: "02",
    title: "Isolated Prowler OCSF Worker",
    subtitle: "One active scan per account with shell=False and streaming parser",
    command: "prowler aws --output-formats json-ocsf --checks-folder custom_checks/",
    bullets: [
      "Treats exit code 3 as healthy findings present, never a crash",
      "Injects 3 custom controls (SQS HTTPS, SNS HTTPS, Lambda concurrency)",
      "Streams large OCSF outputs safely under strict timeout & size caps",
    ],
  },
  {
    index: "03",
    title: "FinOps Waste & Tag Governance",
    subtitle: "Detects idle compute, orphaned EBS, stale snapshots, and gp2 upgrades",
    command: "GET /api/finops/sample?regions=us-east-1,us-west-2,ap-south-1",
    bullets: [
      "Prevents double-counting savings on unattached gp2 volumes",
      "Measures Owner, Env, and Service tag compliance across regions",
      "Works offline with sanitized fixtures or live read-only boto3",
    ],
  },
  {
    index: "04",
    title: "Weighted Scoring, Diff & Reports",
    subtitle: "Tracks open/resolved triage state and exports formula-safe CSV/PDF",
    command: "PATCH /api/findings/bulk · POST /api/reports",
    bullets: [
      "Custom weighted formula excludes Informational, Manual, and Muted rows",
      "Failed or partial scans never mark regressions as fixed",
      "Slack-compatible webhook dispatcher redacts credentials before sending",
    ],
  },
];

export function LandingPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const prefersReduced = useReducedMotion();
  const [heroTabId, setHeroTabId] = useState<HeroTabId>("posture");
  const [activeLayerIdx, setActiveLayerIdx] = useState(0);

  const stackSectionRef = useRef<HTMLElement | null>(null);
  const { scrollYProgress } = useScroll({
    target: stackSectionRef,
    offset: ["start end", "center center"],
  });
  const stackRotateX = useTransform(scrollYProgress, [0, 1], [18, 0]);
  const stackScale = useTransform(scrollYProgress, [0, 1], [0.94, 1]);
  const stackTranslateY = useTransform(scrollYProgress, [0, 1], [32, 0]);

  const activeTab = HERO_TABS.find((t) => t.id === heroTabId) ?? HERO_TABS[0];
  const activeLayer = ARCH_LAYERS[activeLayerIdx] ?? ARCH_LAYERS[0];

  const handlePrimaryAction = () => {
    if (user) {
      navigate("/");
    } else {
      navigate("/login?mode=register");
    }
  };

  return (
    <div className="ck-shell min-h-screen overflow-x-hidden">
      {/* Top Architectural Navigation */}
      <header className="sticky top-0 z-40 border-b border-[var(--color-border)] bg-[var(--color-background-body)]/90 backdrop-blur-md">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })}
            className="flex items-center gap-2.5 cursor-pointer"
          >
            <KavachLogo size={28} />
            <span className="text-base font-medium tracking-tight text-[var(--color-text-primary)]">
              CloudKavach
            </span>
          </button>

          <nav className="hidden md:flex items-center gap-7 text-xs font-medium text-[var(--color-text-secondary)]">
            <a
              href="#telemetry"
              className="hover:text-[var(--color-text-primary)] transition-colors"
            >
              Telemetry
            </a>
            <a
              href="#architecture"
              className="hover:text-[var(--color-text-primary)] transition-colors"
            >
              3D Architecture
            </a>
            <a
              href="#capabilities"
              className="hover:text-[var(--color-text-primary)] transition-colors"
            >
              FinOps & Security
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            <ThemeSwitcher />
            <button
              type="button"
              onClick={() => navigate(user ? "/" : "/login")}
              className="hidden sm:inline-flex px-3 py-1.5 text-xs font-medium text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] transition-colors cursor-pointer"
            >
              {user ? "Dashboard" : "Sign in"}
            </button>
            <Button
              label={user ? "Open console" : "Launch console"}
              variant="primary"
              size="sm"
              endContent={<ArrowRight size={14} strokeWidth={1.6} aria-hidden="true" />}
              onClick={handlePrimaryAction}
            />
          </div>
        </div>
      </header>

      <main className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8">
        {/* SECTION 1: Hero + 3D Multi-Plane Telemetry Console */}
        <section
          id="telemetry"
          className="py-12 lg:py-20 grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center"
        >
          <motion.div
            initial={prefersReduced ? false : { opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: CK_EASE }}
            className="lg:col-span-5 space-y-6"
          >
            <div className="inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-surface)] px-3 py-1 text-xs text-[var(--color-text-secondary)]">
              <StatusDot variant="success" label="Read-only AWS audit engine" />
              <span className="font-mono">Prowler OCSF · FinOps · Terraform</span>
            </div>

            <div className="space-y-3">
              <Heading level={1} type="display-1" weight="medium">
                AWS security posture and cloud waste telemetry in one instrument
              </Heading>
              <Text type="large" color="secondary" display="block">
                Validate read-only IAM roles, run isolated Prowler checks, quantify heuristic EBS and EC2 waste, and verify scan regressions without storing AWS credentials.
              </Text>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Button
                label={user ? "Open live dashboard" : "Create audit workspace"}
                variant="primary"
                size="lg"
                endContent={<ArrowRight size={16} strokeWidth={1.6} aria-hidden="true" />}
                onClick={handlePrimaryAction}
              />
              <Button
                label="Explore 3D stack"
                variant="secondary"
                size="lg"
                onClick={() =>
                  document.getElementById("architecture")?.scrollIntoView({ behavior: "smooth" })
                }
              />
            </div>

            {/* Quiet key metric strip */}
            <div className="grid grid-cols-3 gap-4 pt-4 border-t border-[var(--color-border)]">
              <div>
                <div className="font-mono text-lg font-medium tabular-nums text-[var(--color-text-primary)]">
                  10/6/3/1
                </div>
                <div className="text-xs text-[var(--color-text-secondary)]">Weighted score tiers</div>
              </div>
              <div>
                <div className="font-mono text-lg font-medium tabular-nums text-[var(--color-text-primary)]">
                  3 custom
                </div>
                <div className="text-xs text-[var(--color-text-secondary)]">SQS, SNS, Lambda checks</div>
              </div>
              <div>
                <div className="font-mono text-lg font-medium tabular-nums text-[var(--color-text-primary)]">
                  Zero keys
                </div>
                <div className="text-xs text-[var(--color-text-secondary)]">STS AssumeRole only</div>
              </div>
            </div>
          </motion.div>

          {/* Right: Interactive 3D Multi-Plane Console Stage */}
          <motion.div
            initial={prefersReduced ? false : { opacity: 0, y: 24, rotateX: 8 }}
            animate={{ opacity: 1, y: 0, rotateX: 0 }}
            transition={{ duration: 0.65, ease: CK_EASE }}
            className="lg:col-span-7"
          >
            <Tilt3D maxTilt={7} perspective={1350} scaleOnHover={1.012} className="py-4 px-1 sm:px-3">
              {/* Outer Frame (Depth Plane 0) */}
              <div
                className="relative rounded-[18px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)] p-4 sm:p-6 shadow-2xl"
                style={{ transformStyle: "preserve-3d" }}
              >
                {/* Architectural grid backplane */}
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 rounded-[inherit] opacity-30"
                  style={{
                    backgroundImage:
                      "linear-gradient(to right, var(--color-border) 1px, transparent 1px), linear-gradient(to bottom, var(--color-border) 1px, transparent 1px)",
                    backgroundSize: "32px 32px",
                  }}
                />

                {/* Top Floating FinOps Depth Card (Z = 68px) */}
                <motion.div
                  animate={prefersReduced ? undefined : { y: [0, -4, 0] }}
                  transition={{ duration: 5.2, repeat: Infinity, ease: "easeInOut" }}
                  style={{ transform: "translateZ(68px)" }}
                  className="hidden sm:flex items-center justify-between gap-4 ml-auto mb-3 w-fit min-w-[308px] rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3.5 py-2.5 shadow-xl"
                >
                  <div className="flex items-center gap-2.5 whitespace-nowrap">
                    <Coins size={16} strokeWidth={1.6} className="text-[#10b981] shrink-0" aria-hidden="true" />
                    <div>
                      <div className="text-[11px] text-[var(--color-text-secondary)]">
                        Heuristic FinOps savings
                      </div>
                      <div className="font-mono text-sm font-medium tabular-nums text-[var(--color-text-primary)]">
                        ~$<AnimatedNumber value={Math.round(activeTab.finopsMonthly)} />/mo · 3 regions
                      </div>
                    </div>
                  </div>
                  <div className="shrink-0">
                    <Badge variant="neutral" label={`${activeTab.tagCompliance}% tags`} />
                  </div>
                </motion.div>

                {/* Primary 3D Console Deck (Z = 34px) */}
                <div
                  style={{ transform: "translateZ(34px)", transformStyle: "preserve-3d" }}
                  className="relative ck-panel ck-instrument rounded-[14px] p-4 sm:p-5 space-y-4 bg-[var(--color-background-card)]"
                >
                  {/* Console Header & Scenario Tabs */}
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--color-border)]">
                    <div className="flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                      <StatusDot variant="success" label="Interactive 3D sample readout" />
                      <span className="font-mono">Sample console · 111122223333</span>
                    </div>

                    <div className="inline-flex items-center rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-0.5">
                      {HERO_TABS.map((tab) => {
                        const selected = heroTabId === tab.id;
                        return (
                          <button
                            key={tab.id}
                            type="button"
                            onClick={() => setHeroTabId(tab.id)}
                            className={`relative rounded-[6px] px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                              selected
                                ? "text-[var(--color-text-primary)]"
                                : "text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
                            }`}
                          >
                            {selected && (
                              <motion.span
                                layoutId="landing-hero-tab"
                                transition={{ duration: 0.2, ease: CK_EASE }}
                                className="absolute inset-0 rounded-[6px] bg-[var(--color-background-surface)] border border-[var(--color-border-emphasized)]"
                                aria-hidden="true"
                              />
                            )}
                            <span className="relative z-10">{tab.label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* ScoreRing + Animated Telemetry Bars */}
                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-5 items-center">
                    <div className="sm:col-span-5 flex justify-center">
                      <ScoreRing score={activeTab.score} size={146} label={activeTab.ringLabel} />
                    </div>

                    <div className="sm:col-span-7 space-y-2.5">
                      <div className="text-xs font-mono text-[var(--color-text-secondary)]">
                        {activeTab.subtitle}
                      </div>

                      <div className="space-y-2">
                        {activeTab.bars.map((bar, idx) => {
                          const pct = Math.max(8, Math.round((bar.value / bar.max) * 100));
                          return (
                            <div key={`${activeTab.id}-${bar.label}`} className="space-y-1">
                              <div className="flex items-center justify-between text-xs">
                                <span className="text-[var(--color-text-secondary)]">
                                  {bar.label}
                                </span>
                                <span className="font-mono tabular-nums text-[var(--color-text-primary)]">
                                  {heroTabId === "finops" ? `$${bar.value}/mo` : bar.value}
                                </span>
                              </div>
                              <div className="h-1.5 w-full rounded-full bg-[var(--color-track)] overflow-hidden">
                                <motion.div
                                  initial={{ width: 0 }}
                                  animate={{ width: `${pct}%` }}
                                  transition={{
                                    duration: 0.5,
                                    delay: idx * 0.05,
                                    ease: CK_EASE,
                                  }}
                                  className="h-full rounded-full"
                                  style={{ backgroundColor: bar.color }}
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </div>

                  {/* Live-animated OCSF / FinOps Check Rows */}
                  <AnimatePresence mode="wait">
                    <motion.div
                      key={activeTab.id}
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -4 }}
                      transition={{ duration: 0.18, ease: CK_EASE }}
                      className="space-y-2 pt-1"
                    >
                      {activeTab.rows.map((row) => (
                        <div
                          key={row.id}
                          className="ck-well flex items-center justify-between gap-3 rounded-[8px] px-3 py-2"
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <span
                              className="h-2 w-2 rounded-full shrink-0"
                              style={{ backgroundColor: row.color }}
                              aria-hidden="true"
                            />
                            <span className="font-mono text-xs text-[var(--color-text-primary)] truncate">
                              {row.id}
                            </span>
                          </div>
                          <div className="flex items-center gap-2.5 shrink-0 font-mono text-xs tabular-nums">
                            <span className="text-[var(--color-text-secondary)] hidden sm:inline">
                              {row.tag}
                            </span>
                            <span className="font-medium text-[var(--color-text-primary)]">
                              {row.status}
                            </span>
                          </div>
                        </div>
                      ))}
                    </motion.div>
                  </AnimatePresence>
                </div>

                {/* Bottom Floating Security Depth Card (Z = 82px) */}
                <motion.div
                  animate={prefersReduced ? undefined : { y: [0, 4, 0] }}
                  transition={{ duration: 5.8, repeat: Infinity, ease: "easeInOut" }}
                  style={{ transform: "translateZ(82px)" }}
                  className="hidden sm:flex items-center gap-3 mt-3 w-fit max-w-full rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3.5 py-2.5 shadow-xl"
                >
                  <ShieldCheck
                    size={16}
                    strokeWidth={1.6}
                    className="text-[var(--color-icon-accent)] shrink-0"
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--color-text-primary)]">
                      Read-only worker guard active
                    </div>
                    <div className="font-mono text-[11px] text-[var(--color-text-secondary)] whitespace-nowrap">
                      shell=False · 1 scan/acct lock · Exit 3 = findings
                    </div>
                  </div>
                </motion.div>
              </div>
            </Tilt3D>
          </motion.div>
        </section>

        {/* SECTION 2: Scroll-Linked 3D Isometric Pipeline Stack */}
        <section
          id="architecture"
          ref={stackSectionRef}
          className="py-16 lg:py-24 border-t border-[var(--color-border)] space-y-10"
        >
          <div className="max-w-2xl space-y-2">
            <span className="font-mono text-xs text-[var(--color-text-accent)]">
              3D execution stack
            </span>
            <Heading level={2} weight="medium">
              Four verifiable layers from AWS STS to PostgreSQL reports
            </Heading>
            <Text size="sm" color="secondary" display="block">
              Select any architectural plane to inspect how Prowler execution, FinOps heuristics, and Terraform drift stay isolated and read-only.
            </Text>
          </div>

          <div
            className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center"
            style={{ perspective: "1400px" }}
          >
            {/* Left: Interactive Stacked 3D Planes */}
            <motion.div
              style={
                prefersReduced
                  ? undefined
                  : {
                      rotateX: stackRotateX,
                      scale: stackScale,
                      y: stackTranslateY,
                      transformStyle: "preserve-3d",
                    }
              }
              className="lg:col-span-6 space-y-3"
            >
              {ARCH_LAYERS.map((layer, idx) => {
                const isActive = activeLayerIdx === idx;
                return (
                  <motion.button
                    key={layer.index}
                    type="button"
                    onClick={() => setActiveLayerIdx(idx)}
                    whileHover={prefersReduced ? undefined : { x: 6, scale: 1.01 }}
                    whileTap={{ scale: 0.99 }}
                    transition={{ duration: 0.18, ease: CK_EASE }}
                    style={{
                      transform: isActive ? "translateZ(28px)" : "translateZ(0px)",
                    }}
                    className={`w-full text-left rounded-[14px] border p-4 sm:p-5 transition-colors cursor-pointer ${
                      isActive
                        ? "border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)] shadow-lg"
                        : "border-[var(--color-border)] bg-[var(--color-background-card)] hover:border-[var(--color-border-emphasized)]"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="flex items-start gap-3.5 min-w-0">
                        <span
                          className={`font-mono text-xs px-2 py-1 rounded-[6px] border shrink-0 ${
                            isActive
                              ? "border-[var(--color-accent)] bg-[var(--color-accent-muted)] text-[var(--color-text-accent)]"
                              : "border-[var(--color-border)] bg-[var(--color-background-muted)] text-[var(--color-text-secondary)]"
                          }`}
                        >
                          {layer.index}
                        </span>
                        <div className="min-w-0 space-y-1">
                          <div className="text-sm font-medium text-[var(--color-text-primary)]">
                            {layer.title}
                          </div>
                          <div className="text-xs text-[var(--color-text-secondary)]">
                            {layer.subtitle}
                          </div>
                        </div>
                      </div>
                      <Layers
                        size={16}
                        strokeWidth={1.5}
                        className={
                          isActive
                            ? "text-[var(--color-icon-accent)] shrink-0"
                            : "text-[var(--color-icon-secondary)] shrink-0"
                        }
                        aria-hidden="true"
                      />
                    </div>
                  </motion.button>
                );
              })}
            </motion.div>

            {/* Right: 3D Layer Inspector Panel */}
            <div className="lg:col-span-6">
              <Tilt3D maxTilt={5} perspective={1200}>
                <div className="ck-panel ck-instrument rounded-[16px] p-6 sm:p-8 space-y-5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-[var(--color-text-accent)]">
                      Layer {activeLayer.index} specification
                    </span>
                    <Badge variant="neutral" label="Read-only verified" />
                  </div>

                  <AnimatePresence mode="wait">
                    <motion.div
                      key={activeLayer.index}
                      initial={{ opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.2, ease: CK_EASE }}
                      className="space-y-5"
                    >
                      <div className="space-y-1.5">
                        <Heading level={3} weight="medium">
                          {activeLayer.title}
                        </Heading>
                        <Text size="sm" color="secondary" display="block">
                          {activeLayer.subtitle}
                        </Text>
                      </div>

                      <div className="ck-well rounded-[10px] px-4 py-3 flex items-center gap-3 overflow-x-auto">
                        <Terminal
                          size={15}
                          strokeWidth={1.5}
                          className="text-[var(--color-icon-accent)] shrink-0"
                          aria-hidden="true"
                        />
                        <code className="font-mono text-xs text-[var(--color-text-primary)] whitespace-nowrap">
                          {activeLayer.command}
                        </code>
                      </div>

                      <ul className="space-y-2.5 text-sm text-[var(--color-text-secondary)]">
                        {activeLayer.bullets.map((bullet) => (
                          <li key={bullet} className="flex items-start gap-2.5">
                            <span
                              className="mt-1.5 h-1.5 w-1.5 rounded-full bg-[var(--color-accent)] shrink-0"
                              aria-hidden="true"
                            />
                            <span>{bullet}</span>
                          </li>
                        ))}
                      </ul>
                    </motion.div>
                  </AnimatePresence>
                </div>
              </Tilt3D>
            </div>
          </div>
        </section>

        {/* SECTION 3: Asymmetric 3D Tilt Capability Bento */}
        <section
          id="capabilities"
          className="py-16 lg:py-24 border-t border-[var(--color-border)] space-y-10"
        >
          <div className="max-w-2xl space-y-2">
            <span className="font-mono text-xs text-[var(--color-text-accent)]">
              Capabilities
            </span>
            <Heading level={2} weight="medium">
              Security auditing, FinOps waste analysis, and IaC drift guardrails
            </Heading>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Wide Card 1 (7 cols) */}
            <Tilt3D className="lg:col-span-7" maxTilt={5}>
              <div className="ck-panel rounded-[16px] p-6 h-full flex flex-col justify-between gap-6">
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                      <GitCompare size={15} strokeWidth={1.5} aria-hidden="true" />
                      <span>Scan regression engine</span>
                    </span>
                    <span className="font-mono text-xs text-[var(--color-text-secondary)]">
                      /api/scans/&#123;id&#125;/compare
                    </span>
                  </div>
                  <Heading level={3} weight="medium">
                    Stateful lifecycle triage and safe diffing
                  </Heading>
                  <Text size="sm" color="secondary" display="block">
                    Findings persist across scans as open, in progress, resolved, or accepted risk. Resolved checks reopen automatically if they regress, while failed or narrower scans never falsely mark findings fixed.
                  </Text>
                </div>

                <div
                  style={{ transform: "translateZ(24px)" }}
                  className="ck-well rounded-[12px] p-4 space-y-3"
                >
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-[var(--color-text-secondary)]">
                      Baseline 9b2590 → Target 0333dc
                    </span>
                    <span className="text-[#10b981]">1 fixed · 1 new · 1 still open</span>
                  </div>
                  <div className="h-2.5 w-full rounded-full overflow-hidden flex bg-[var(--color-track)]">
                    <div className="h-full bg-[#e5484d]" style={{ width: "33.3%" }} />
                    <div className="h-full bg-[#10b981]" style={{ width: "33.3%" }} />
                    <div className="h-full bg-[#d97706]" style={{ width: "33.4%" }} />
                  </div>
                </div>
              </div>
            </Tilt3D>

            {/* Compact Card 2 (5 cols) */}
            <Tilt3D className="lg:col-span-5" maxTilt={6}>
              <div className="ck-panel rounded-[16px] p-6 h-full flex flex-col justify-between gap-5">
                <div className="space-y-2">
                  <div className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                    <Lock size={15} strokeWidth={1.5} aria-hidden="true" />
                    <span>Custom Prowler checks</span>
                  </div>
                  <Heading level={3} weight="medium">
                    3 verified AWS custom controls
                  </Heading>
                  <Text size="sm" color="secondary" display="block">
                    Executed natively inside Prowler via --checks-folder with OCSF metadata.
                  </Text>
                </div>

                <div style={{ transform: "translateZ(22px)" }} className="space-y-2 font-mono text-xs">
                  <div className="ck-well rounded-[8px] px-3 py-2 flex items-center justify-between">
                    <span className="truncate">sqs_queue_policy_https_enforced</span>
                    <span className="text-[#d97706]">High</span>
                  </div>
                  <div className="ck-well rounded-[8px] px-3 py-2 flex items-center justify-between">
                    <span className="truncate">sns_topic_policy_https_enforced</span>
                    <span className="text-[#d97706]">High</span>
                  </div>
                  <div className="ck-well rounded-[8px] px-3 py-2 flex items-center justify-between">
                    <span className="truncate">awslambda_function_reserved_concurrency</span>
                    <span className="text-[#f59e0b]">Medium</span>
                  </div>
                </div>
              </div>
            </Tilt3D>

            {/* Compact Card 3 (5 cols) */}
            <Tilt3D className="lg:col-span-5" maxTilt={6}>
              <div className="ck-panel rounded-[16px] p-6 h-full flex flex-col justify-between gap-5">
                <div className="space-y-2">
                  <div className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                    <FileSpreadsheet size={15} strokeWidth={1.5} aria-hidden="true" />
                    <span>Audit exports & alerts</span>
                  </div>
                  <Heading level={3} weight="medium">
                    Formula-safe CSV, PDF, and Slack alerts
                  </Heading>
                  <Text size="sm" color="secondary" display="block">
                    Neutralizes leading spreadsheet formula triggers, embeds FinOps waste tables, and redacts credentials in Slack alert payloads.
                  </Text>
                </div>

                <div
                  style={{ transform: "translateZ(22px)" }}
                  className="ck-well rounded-[10px] px-3.5 py-3 font-mono text-xs text-[var(--color-text-secondary)] flex items-center justify-between"
                >
                  <span>CSV injection guard</span>
                  <span className="text-[var(--color-text-primary)]">= + - @ \t \r</span>
                </div>
              </div>
            </Tilt3D>

            {/* Wide Card 4 (7 cols) */}
            <Tilt3D className="lg:col-span-7" maxTilt={5}>
              <div className="ck-panel rounded-[16px] p-6 h-full flex flex-col justify-between gap-6">
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                      <Activity size={15} strokeWidth={1.5} aria-hidden="true" />
                      <span>FinOps waste module</span>
                    </span>
                    <span className="font-mono text-xs text-[var(--color-text-secondary)]">
                      Heuristic reference rates
                    </span>
                  </div>
                  <Heading level={3} weight="medium">
                    Offline-testable cloud cost & tag waste scanner
                  </Heading>
                  <Text size="sm" color="secondary" display="block">
                    Evaluates unattached EBS volumes, stale snapshots beyond configurable day thresholds, gp2-to-gp3 migration candidates, low-CPU EC2 instances, and required Owner/Env/Service tags.
                  </Text>
                </div>

                <div
                  style={{ transform: "translateZ(24px)" }}
                  className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs"
                >
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">Idle EC2</div>
                    <div className="mt-1 font-mono font-medium text-[var(--color-text-primary)]">
                      ~$112.05/mo
                    </div>
                  </div>
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">Unattached EBS</div>
                    <div className="mt-1 font-mono font-medium text-[var(--color-text-primary)]">
                      ~$60.00/mo
                    </div>
                  </div>
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">Stale Snapshots</div>
                    <div className="mt-1 font-mono font-medium text-[var(--color-text-primary)]">
                      ~$51.00/mo
                    </div>
                  </div>
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">gp2 → gp3</div>
                    <div className="mt-1 font-mono font-medium text-[var(--color-text-primary)]">
                      ~$22.00/mo
                    </div>
                  </div>
                </div>
              </div>
            </Tilt3D>
          </div>
        </section>

        {/* SECTION 4: Closing CTA */}
        <section className="py-12 lg:py-16 border-t border-[var(--color-border)]">
          <div className="ck-panel ck-instrument rounded-[16px] p-6 sm:p-10 flex flex-col md:flex-row md:items-center md:justify-between gap-6">
            <div className="space-y-2 max-w-xl">
              <Heading level={2} weight="medium">
                Inspect sample OCSF & FinOps telemetry in seconds
              </Heading>
              <Text size="sm" color="secondary" display="block">
                Create an account to load the built-in sanitized sandbox workspace or connect your own read-only AWS IAM Role ARN.
              </Text>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <Button
                label={user ? "Go to dashboard" : "Sign in"}
                variant="secondary"
                size="md"
                onClick={() => navigate(user ? "/" : "/login")}
              />
              <Button
                label={user ? "Open FinOps explorer" : "Create workspace"}
                variant="primary"
                size="md"
                endContent={<ArrowRight size={15} strokeWidth={1.6} aria-hidden="true" />}
                onClick={() =>
                  navigate(user ? "/finops" : "/login?mode=register")
                }
              />
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-[var(--color-border)] py-8">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs text-[var(--color-text-secondary)]">
          <div className="flex items-center gap-2">
            <KavachLogo size={18} />
            <span>CloudKavach · Read-only AWS Security & FinOps Platform</span>
          </div>
          <div className="font-mono">Built on Prowler JSON-OCSF, FastAPI, React & Terraform</div>
        </div>
      </footer>
    </div>
  );
}
