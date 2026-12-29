import { useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Check,
  Coins,
  FileSpreadsheet,
  GitCompare,
  Layers,
  Lock,
  ShieldCheck,
  Sliders,
  Terminal,
} from "lucide-react";
import {
  AnimatePresence,
  motion,
  useReducedMotion,
  useScroll,
  useSpring,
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
  shortSpec: string;
  subtitle: string;
  command: string;
  bullets: string[];
}

const ARCH_LAYERS: ArchLayer[] = [
  {
    index: "01",
    title: "Read-only STS & Terraform IAM",
    shortSpec: "AssumeRole · terraform plan -detailed-exitcode",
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
    shortSpec: "json-ocsf · shell=False · --checks-folder",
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
    shortSpec: "3 AWS regions · EBS / Snapshots / Idle EC2",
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
    shortSpec: "PATCH /api/findings/bulk · CSV & PDF",
    subtitle: "Tracks open/resolved triage state and exports formula-safe CSV/PDF",
    command: "PATCH /api/findings/bulk · POST /api/reports",
    bullets: [
      "Custom weighted formula excludes Informational, Manual, and Muted rows",
      "Failed or partial scans never mark regressions as fixed",
      "Slack-compatible webhook dispatcher redacts credentials before sending",
    ],
  },
];

const MARQUEE_SIGNALS = [
  "s3_bucket_level_public_access_block · Critical (10)",
  "finops_ec2_idle_instance · Heuristic ~$35.04/mo",
  "sqs_queue_policy_https_enforced · Custom check",
  "terraform plan -detailed-exitcode · Drift guard",
  "PATCH /api/findings/bulk · Batch triage",
  "CSV formula neutralization · = + - @ \\t \\r",
  "Exit code 3 · Healthy Prowler scan with findings",
  "STS AssumeRole + ExternalId · Zero stored keys",
];

interface SimulatorToggle {
  id: string;
  label: string;
  meta: string;
  weightGain: number;
  savingsUsd: number;
}

const SIMULATOR_ACTIONS: SimulatorToggle[] = [
  {
    id: "s3_block",
    label: "Enable S3 Block Public Access",
    meta: "Critical +10 pts",
    weightGain: 10,
    savingsUsd: 0,
  },
  {
    id: "sqs_https",
    label: "Enforce SQS HTTPS Resource Policy",
    meta: "High +6 pts",
    weightGain: 6,
    savingsUsd: 0,
  },
  {
    id: "ec2_idle",
    label: "Rightsize idle m5.large (1.8% CPU)",
    meta: "-$35.04/mo",
    weightGain: 0,
    savingsUsd: 35.04,
  },
  {
    id: "ebs_unattached",
    label: "Retire unattached 400 GiB gp2 volume",
    meta: "-$40.00/mo",
    weightGain: 0,
    savingsUsd: 40.0,
  },
];

export function LandingPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const prefersReduced = useReducedMotion();
  const [heroTabId, setHeroTabId] = useState<HeroTabId>("posture");
  const [activeLayerIdx, setActiveLayerIdx] = useState(0);
  const [enabledActions, setEnabledActions] = useState<string[]>(["s3_block"]);

  const { scrollYProgress } = useScroll();
  const progressBar = useSpring(scrollYProgress, { stiffness: 180, damping: 28 });

  const stackSectionRef = useRef<HTMLElement | null>(null);
  const { scrollYProgress: stackProgress } = useScroll({
    target: stackSectionRef,
    offset: ["start end", "center center"],
  });
  const stackRotateX = useTransform(stackProgress, [0, 1], [48, 36]);
  const stackRotateZ = useTransform(stackProgress, [0, 1], [-18, -10]);
  const stackScale = useTransform(stackProgress, [0, 1], [0.92, 1]);

  const activeTab = HERO_TABS.find((t) => t.id === heroTabId) ?? HERO_TABS[0];
  const activeLayer = ARCH_LAYERS[activeLayerIdx] ?? ARCH_LAYERS[0];

  const simMetrics = useMemo(() => {
    const basePassed = 132;
    const baseFailed = 24;
    const baseSavings = 245.05;
    let gained = 0;
    let saved = 0;
    for (const act of SIMULATOR_ACTIONS) {
      if (enabledActions.includes(act.id)) {
        gained += act.weightGain;
        saved += act.savingsUsd;
      }
    }
    const nextPassed = basePassed + gained;
    const nextFailed = Math.max(0, baseFailed - gained);
    const total = nextPassed + nextFailed;
    const nextScore = total > 0 ? Number(((nextPassed / total) * 100).toFixed(1)) : 100;
    const remainingWaste = Math.max(0, Number((baseSavings - saved).toFixed(2)));
    return {
      score: nextScore,
      recoveredUsd: Number(saved.toFixed(2)),
      remainingWaste,
    };
  }, [enabledActions]);

  const toggleAction = (id: string) => {
    setEnabledActions((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handlePrimaryAction = () => {
    if (user) {
      navigate("/");
    } else {
      navigate("/login?mode=register");
    }
  };

  return (
    <div className="ck-shell min-h-screen overflow-x-hidden relative">
      {/* Top Architectural Navigation + Scroll Progress Rail */}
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
            <a href="#telemetry" className="hover:text-[var(--color-text-primary)] transition-colors">
              3D Telemetry
            </a>
            <a href="#architecture" className="hover:text-[var(--color-text-primary)] transition-colors">
              Exploded Stack
            </a>
            <a href="#capabilities" className="hover:text-[var(--color-text-primary)] transition-colors">
              Simulator & Controls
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
        {!prefersReduced && (
          <motion.div
            aria-hidden="true"
            style={{ scaleX: progressBar, transformOrigin: "left" }}
            className="h-[2px] w-full bg-[var(--color-accent)]"
          />
        )}
      </header>

      <main className="relative">
        {/* SECTION 1: Hero with 3D Receding Grid Horizon + Deep Multi-Plane Console */}
        <section id="telemetry" className="relative pt-10 pb-14 lg:pt-16 lg:pb-20 overflow-hidden">
          {/* Perspective 3D Architectural Coordinate Floor */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 top-0 h-[520px] ck-grid-horizon opacity-45"
          />

          <div className="relative max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
            <motion.div
              initial={prefersReduced ? false : { opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.48, ease: CK_EASE }}
              className="lg:col-span-5 space-y-6"
            >
              <div className="inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)] px-3 py-1 text-xs text-[var(--color-text-secondary)]">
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

              {/* Staggered Metric Trio */}
              <div className="grid grid-cols-3 gap-4 pt-4 border-t border-[var(--color-border)]">
                {[
                  { figure: "10/6/3/1", caption: "Weighted score tiers" },
                  { figure: "3 custom", caption: "SQS, SNS, Lambda" },
                  { figure: "Zero keys", caption: "STS AssumeRole only" },
                ].map((metric, idx) => (
                  <motion.div
                    key={metric.figure}
                    initial={prefersReduced ? false : { opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.35, delay: 0.14 + idx * 0.06, ease: CK_EASE }}
                  >
                    <div className="font-mono text-lg font-medium tabular-nums text-[var(--color-text-primary)]">
                      {metric.figure}
                    </div>
                    <div className="text-xs text-[var(--color-text-secondary)]">
                      {metric.caption}
                    </div>
                  </motion.div>
                ))}
              </div>
            </motion.div>

            {/* Right: Resting 3D Perspective Stage with True Overhanging Depth Layers */}
            <motion.div
              initial={prefersReduced ? false : { opacity: 0, y: 24 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, ease: CK_EASE }}
              className="lg:col-span-7 py-6 sm:px-4"
            >
              <Tilt3D
                baseRotateX={3}
                baseRotateY={-6}
                maxTilt={7}
                perspective={1300}
                scaleOnHover={1}
              >
                <div
                  className="relative rounded-[18px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)] p-4 sm:p-6 shadow-2xl"
                  style={{ transformStyle: "preserve-3d" }}
                >
                  {/* Animated sweeping telemetry beam inside the console container */}
                  {!prefersReduced && (
                    <div
                      aria-hidden="true"
                      className="pointer-events-none absolute inset-0 overflow-hidden rounded-[inherit]"
                    >
                      <div
                        className="ck-scan-beam h-12 w-full opacity-20"
                        style={{
                          background:
                            "linear-gradient(to bottom, transparent, var(--color-accent), transparent)",
                        }}
                      />
                    </div>
                  )}

                  {/* Overhanging Top-Right FinOps Pod (Z = 78px) */}
                  <motion.div
                    animate={prefersReduced ? undefined : { y: [0, -5, 0] }}
                    transition={{ duration: 4.8, repeat: Infinity, ease: "easeInOut" }}
                    style={{ transform: "translateZ(78px)" }}
                    className="hidden sm:flex items-center justify-between gap-4 ml-auto -mt-2 mb-3 w-fit min-w-[312px] rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3.5 py-2.5 shadow-2xl"
                  >
                    <div className="flex items-center gap-2.5 whitespace-nowrap">
                      <Coins
                        size={16}
                        strokeWidth={1.6}
                        className="text-[#10b981] shrink-0"
                        aria-hidden="true"
                      />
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

                  {/* Primary 3D Console Plate (Z = 38px) */}
                  <div
                    style={{ transform: "translateZ(38px)", transformStyle: "preserve-3d" }}
                    className="relative ck-panel ck-instrument rounded-[14px] p-4 sm:p-5 space-y-4 bg-[var(--color-background-card)] shadow-xl"
                  >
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

                  {/* Overhanging Bottom-Left Guard Pod (Z = 92px) */}
                  <motion.div
                    animate={prefersReduced ? undefined : { y: [0, 5, 0] }}
                    transition={{ duration: 5.6, repeat: Infinity, ease: "easeInOut" }}
                    style={{ transform: "translateZ(92px)" }}
                    className="hidden sm:flex items-center gap-3 mt-3 -mb-2 w-fit max-w-full rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3.5 py-2.5 shadow-2xl"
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
          </div>
        </section>

        {/* Continuous Telemetry Marquee Ribbon */}
        <div className="ck-marquee-wrapper border-y border-[var(--color-border)] bg-[var(--color-background-surface)]/70 py-3 overflow-hidden">
          <div className="ck-marquee gap-8 items-center">
            {[...MARQUEE_SIGNALS, ...MARQUEE_SIGNALS].map((sig, i) => (
              <span
                key={`${sig}-${i}`}
                className="inline-flex items-center gap-2.5 font-mono text-xs text-[var(--color-text-secondary)] whitespace-nowrap"
              >
                <span
                  className="h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]"
                  aria-hidden="true"
                />
                <span>{sig}</span>
              </span>
            ))}
          </div>
        </div>

        {/* SECTION 2: Exploded 3D Isometric Architecture Stack */}
        <section
          id="architecture"
          ref={stackSectionRef}
          className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-24 space-y-12"
        >
          <motion.div
            initial={prefersReduced ? false : { opacity: 0, y: 16 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.15 }}
            transition={{ duration: 0.4, ease: CK_EASE }}
            className="max-w-2xl space-y-2"
          >
            <span className="font-mono text-xs text-[var(--color-text-accent)]">
              3D execution stack
            </span>
            <Heading level={2} weight="medium">
              Four verifiable layers from AWS STS to PostgreSQL reports
            </Heading>
            <Text size="sm" color="secondary" display="block">
              Click any 3D circuit plane to pull it out of the stack and inspect how Prowler isolation, FinOps heuristics, and Terraform drift operate.
            </Text>
          </motion.div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            {/* Left: Exploded 3D Isometric Plate Stack */}
            <div
              className="lg:col-span-6 flex items-center justify-center py-6 sm:py-10"
              style={{ perspective: "1300px" }}
            >
              <motion.div
                style={
                  prefersReduced
                    ? undefined
                    : {
                        rotateX: stackRotateX,
                        rotateZ: stackRotateZ,
                        scale: stackScale,
                        transformStyle: "preserve-3d",
                      }
                }
                className="w-full max-w-[460px] space-y-3.5"
              >
                {ARCH_LAYERS.map((layer, idx) => {
                  const isActive = activeLayerIdx === idx;
                  const baseZ = (ARCH_LAYERS.length - 1 - idx) * 26;
                  return (
                    <motion.button
                      key={layer.index}
                      type="button"
                      onClick={() => setActiveLayerIdx(idx)}
                      animate={
                        prefersReduced
                          ? undefined
                          : {
                              x: isActive ? 24 : 0,
                              z: isActive ? baseZ + 28 : baseZ,
                            }
                      }
                      whileHover={
                        prefersReduced
                          ? undefined
                          : { x: isActive ? 26 : 12, z: baseZ + 20 }
                      }
                      transition={{ type: "spring", stiffness: 260, damping: 22 }}
                      style={{ transformStyle: "preserve-3d" }}
                      className={`w-full text-left rounded-[14px] border p-4 sm:p-5 transition-colors cursor-pointer ${
                        isActive
                          ? "border-[var(--color-accent)] bg-[var(--color-background-popover)] shadow-2xl"
                          : "border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)] shadow-lg"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-4">
                        <div className="flex items-center gap-3 min-w-0">
                          <span
                            className={`font-mono text-xs px-2 py-1 rounded-[6px] border shrink-0 ${
                              isActive
                                ? "border-[var(--color-accent)] bg-[var(--color-accent-muted)] text-[var(--color-text-accent)]"
                                : "border-[var(--color-border)] bg-[var(--color-background-muted)] text-[var(--color-text-secondary)]"
                            }`}
                          >
                            {layer.index}
                          </span>
                          <div className="min-w-0">
                            <div className="text-sm font-medium text-[var(--color-text-primary)] truncate">
                              {layer.title}
                            </div>
                            <div className="font-mono text-[11px] text-[var(--color-text-secondary)] truncate">
                              {layer.shortSpec}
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
            </div>

            {/* Right: 3D Spec Inspector */}
            <div className="lg:col-span-6">
              <Tilt3D baseRotateX={2} baseRotateY={-4} maxTilt={6} perspective={1200}>
                <div className="ck-panel ck-instrument rounded-[16px] p-6 sm:p-8 space-y-5 shadow-2xl">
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

                      <div
                        style={{ transform: "translateZ(20px)" }}
                        className="ck-well rounded-[10px] px-4 py-3 flex items-center gap-3 overflow-x-auto"
                      >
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

        {/* SECTION 3: Interactive Posture & FinOps Simulator + 3D Bento Grid */}
        <section
          id="capabilities"
          className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-24 border-t border-[var(--color-border)] space-y-10"
        >
          <motion.div
            initial={prefersReduced ? false : { opacity: 0, y: 16 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.15 }}
            transition={{ duration: 0.4, ease: CK_EASE }}
            className="max-w-2xl space-y-2"
          >
            <span className="font-mono text-xs text-[var(--color-text-accent)]">
              Interactive simulation & controls
            </span>
            <Heading level={2} weight="medium">
              Test score impact and FinOps savings before touching production
            </Heading>
          </motion.div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Live Interactive Remediation & Savings Simulator (7 cols) */}
            <Tilt3D className="lg:col-span-7" baseRotateX={0} maxTilt={3.5} scaleOnHover={1}>
              <div className="ck-panel ck-instrument rounded-[16px] p-6 h-full flex flex-col justify-between gap-6">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-1">
                    <span className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                      <Sliders size={15} strokeWidth={1.5} aria-hidden="true" />
                      <span>Live remediation simulator</span>
                    </span>
                    <Heading level={3} weight="medium">
                      Weighted posture & FinOps impact
                    </Heading>
                  </div>
                  <div className="font-mono text-xs text-[var(--color-text-accent)]">
                    Recovered ~${simMetrics.recoveredUsd.toFixed(2)}/mo
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-12 gap-5 items-center">
                  <div
                    style={{ transform: "translateZ(26px)" }}
                    className="sm:col-span-5 flex flex-col items-center gap-2"
                  >
                    <ScoreRing score={simMetrics.score} size={148} label="Simulated score" />
                    <div className="font-mono text-xs text-[var(--color-text-secondary)] tabular-nums">
                      Remaining waste: ~${simMetrics.remainingWaste.toFixed(2)}/mo
                    </div>
                  </div>

                  <div className="sm:col-span-7 space-y-2">
                    {SIMULATOR_ACTIONS.map((act) => {
                      const active = enabledActions.includes(act.id);
                      return (
                        <button
                          key={act.id}
                          type="button"
                          onClick={() => toggleAction(act.id)}
                          className={`w-full rounded-[10px] border px-3.5 py-2.5 flex items-center justify-between gap-3 text-left transition-colors cursor-pointer ${
                            active
                              ? "border-[var(--color-accent)] bg-[var(--color-accent-muted)]"
                              : "border-[var(--color-border)] bg-[var(--color-background-muted)] hover:border-[var(--color-border-emphasized)]"
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <span
                              className={`h-4 w-4 rounded-[4px] border flex items-center justify-center shrink-0 ${
                                active
                                  ? "border-[var(--color-accent)] bg-[var(--color-accent)] text-[var(--color-on-accent)]"
                                  : "border-[var(--color-border-control)]"
                              }`}
                            >
                              {active && <Check size={11} strokeWidth={2.5} aria-hidden="true" />}
                            </span>
                            <span className="text-xs font-medium text-[var(--color-text-primary)] truncate">
                              {act.label}
                            </span>
                          </div>
                          <span className="font-mono text-[11px] tabular-nums text-[var(--color-text-secondary)] shrink-0">
                            {act.meta}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
            </Tilt3D>

            {/* Custom Controls Card (5 cols) */}
            <Tilt3D className="lg:col-span-5" baseRotateX={2} maxTilt={6}>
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

                <div style={{ transform: "translateZ(26px)" }} className="space-y-2 font-mono text-xs">
                  <div className="ck-well rounded-[8px] px-3 py-2.5 flex items-center justify-between">
                    <span className="truncate">sqs_queue_policy_https_enforced</span>
                    <span className="text-[#d97706]">High</span>
                  </div>
                  <div className="ck-well rounded-[8px] px-3 py-2.5 flex items-center justify-between">
                    <span className="truncate">sns_topic_policy_https_enforced</span>
                    <span className="text-[#d97706]">High</span>
                  </div>
                  <div className="ck-well rounded-[8px] px-3 py-2.5 flex items-center justify-between">
                    <span className="truncate">awslambda_function_reserved_concurrency</span>
                    <span className="text-[#f59e0b]">Medium</span>
                  </div>
                </div>
              </div>
            </Tilt3D>

            {/* Scan Diff Card (5 cols) */}
            <Tilt3D className="lg:col-span-5" maxTilt={6}>
              <div className="ck-panel rounded-[16px] p-6 h-full flex flex-col justify-between gap-5">
                <div className="space-y-2">
                  <div className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                    <GitCompare size={15} strokeWidth={1.5} aria-hidden="true" />
                    <span>Regression protection</span>
                  </div>
                  <Heading level={3} weight="medium">
                    Auto-reopen & safe scan diffing
                  </Heading>
                  <Text size="sm" color="secondary" display="block">
                    Resolved findings reopen if they fail again; failed or narrower partial scans never mark anything fixed.
                  </Text>
                </div>

                <div
                  style={{ transform: "translateZ(24px)" }}
                  className="ck-well rounded-[12px] p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-[var(--color-text-secondary)]">9b2590 → 0333dc</span>
                    <span className="text-[#10b981]">1 fixed · 1 new · 1 open</span>
                  </div>
                  <div className="h-2.5 w-full rounded-full overflow-hidden flex bg-[var(--color-track)]">
                    <div className="h-full bg-[#e5484d]" style={{ width: "33.3%" }} />
                    <div className="h-full bg-[#10b981]" style={{ width: "33.3%" }} />
                    <div className="h-full bg-[#d97706]" style={{ width: "33.4%" }} />
                  </div>
                </div>
              </div>
            </Tilt3D>

            {/* Exports + Terraform Card (7 cols) */}
            <Tilt3D className="lg:col-span-7" maxTilt={5}>
              <div className="ck-panel rounded-[16px] p-6 h-full flex flex-col justify-between gap-6">
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                      <FileSpreadsheet size={15} strokeWidth={1.5} aria-hidden="true" />
                      <span>Exports, Terraform IaC & Webhook alerts</span>
                    </span>
                    <Activity size={15} strokeWidth={1.5} className="text-[var(--color-icon-accent)]" />
                  </div>
                  <Heading level={3} weight="medium">
                    Formula-safe CSV/PDF, IaC drift scripts, and redacted Slack webhooks
                  </Heading>
                  <Text size="sm" color="secondary" display="block">
                    Neutralizes spreadsheet formula triggers, bundles FinOps savings summaries into PDF reports, validates Terraform IAM policies in CI, and redacts AWS secrets before dispatching Slack alerts.
                  </Text>
                </div>

                <div
                  style={{ transform: "translateZ(24px)" }}
                  className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs font-mono"
                >
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">CSV injection guard</div>
                    <div className="mt-1 text-[var(--color-text-primary)]">= + - @ \t \r</div>
                  </div>
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">Terraform drift</div>
                    <div className="mt-1 text-[var(--color-text-primary)]">-detailed-exitcode</div>
                  </div>
                  <div className="ck-well rounded-[8px] p-3">
                    <div className="text-[var(--color-text-secondary)]">Slack alert payload</div>
                    <div className="mt-1 text-[var(--color-text-primary)]">Webhook redacted</div>
                  </div>
                </div>
              </div>
            </Tilt3D>
          </div>
        </section>

        {/* SECTION 4: Closing CTA */}
        <section className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-16 border-t border-[var(--color-border)]">
          <Tilt3D maxTilt={3} scaleOnHover={1.006}>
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
                  onClick={() => navigate(user ? "/finops" : "/login?mode=register")}
                />
              </div>
            </div>
          </Tilt3D>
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
