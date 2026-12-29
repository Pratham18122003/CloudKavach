import { useEffect, useState, type FormEvent } from "react";
import { ArrowLeft, ArrowRight, Lock } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { ApiError } from "../api/client";
import { AnimatedNumber } from "../components/AnimatedNumber";
import { KavachLogo } from "../components/KavachLogo";
import { ScoreRing } from "../components/ScoreRing";
import { ThemeSwitcher } from "../components/ThemeSwitcher";
import { useAuth } from "../context/AuthContext";
import { CK_EASE } from "../lib/motion";

type PreviewScenarioId = "baseline" | "custom" | "drift";

interface PreviewScenario {
  id: PreviewScenarioId;
  label: string;
  score: number;
  passedWeight: number;
  failedWeight: number;
  summary: string;
  rows: {
    id: string;
    service: string;
    severity: string;
    status: string;
    color: string;
  }[];
}

const PREVIEW_SCENARIOS: PreviewScenario[] = [
  {
    id: "baseline",
    label: "Posture baseline",
    score: 84.6,
    passedWeight: 132,
    failedWeight: 24,
    summary: "Prowler JSON-OCSF · Critical 10 · High 6 · Medium 3 · Low 1",
    rows: [
      {
        id: "s3_bucket_level_public_access_block",
        service: "s3",
        severity: "Critical",
        status: "FAIL",
        color: "#e5484d",
      },
      {
        id: "iam_root_hardware_mfa_enabled",
        service: "iam",
        severity: "Critical",
        status: "PASS",
        color: "#4cc38a",
      },
      {
        id: "cloudtrail_multi_region_enabled",
        service: "cloudtrail",
        severity: "High",
        status: "PASS",
        color: "#4cc38a",
      },
    ],
  },
  {
    id: "custom",
    label: "Custom checks",
    score: 91.2,
    passedWeight: 156,
    failedWeight: 15,
    summary: "3 custom Prowler controls loaded via --checks-folder",
    rows: [
      {
        id: "sqs_queue_https_only_policy",
        service: "sqs",
        severity: "High",
        status: "FAIL",
        color: "#d97706",
      },
      {
        id: "sns_topic_https_only_policy",
        service: "sns",
        severity: "High",
        status: "PASS",
        color: "#4cc38a",
      },
      {
        id: "awslambda_function_reserved_concurrency_configured",
        service: "awslambda",
        severity: "Medium",
        status: "PASS",
        color: "#4cc38a",
      },
    ],
  },
  {
    id: "drift",
    label: "Drift delta",
    score: 96.4,
    passedWeight: 162,
    failedWeight: 6,
    summary: "Scan comparison · +11.8% vs baseline · 2 fixed · 1 still open",
    rows: [
      {
        id: "s3_bucket_level_public_access_block",
        service: "s3",
        severity: "Critical",
        status: "FIXED",
        color: "#4cc38a",
      },
      {
        id: "sqs_queue_https_only_policy",
        service: "sqs",
        severity: "High",
        status: "FIXED",
        color: "#4cc38a",
      },
      {
        id: "ec2_ebs_default_encryption",
        service: "ec2",
        severity: "High",
        status: "OPEN",
        color: "#d97706",
      },
    ],
  },
];

export function LoginPage() {
  const { login, register } = useAuth();
  const [searchParams] = useSearchParams();
  const initialMode = searchParams.get("mode") === "register" ? "register" : "login";
  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [scenarioId, setScenarioId] = useState<PreviewScenarioId>("baseline");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const paramMode = searchParams.get("mode");
    if (paramMode === "register" || paramMode === "login") {
      setMode(paramMode);
    }
  }, [searchParams]);

  const activeScenario =
    PREVIEW_SCENARIOS.find((s) => s.id === scenarioId) ?? PREVIEW_SCENARIOS[0];

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email, password);
      } else {
        await register(email, fullName, password);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="ck-shell min-h-screen flex items-center justify-center px-4 py-10 sm:px-8">
      <div className="w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
        {/* Left: Product Context & Interactive Sample Instrument */}
        <div className="lg:col-span-7 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <RouterLink
                to="/welcome"
                className="inline-flex items-center gap-3 hover:opacity-90 transition-opacity"
              >
                <KavachLogo size={32} />
                <span className="text-lg font-medium tracking-tight text-[var(--color-text-primary)]">
                  CloudKavach
                </span>
              </RouterLink>
              <RouterLink
                to="/welcome"
                className="inline-flex items-center gap-1 rounded-[6px] border border-[var(--color-border)] bg-[var(--color-background-surface)] px-2.5 py-1 text-xs text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] transition-colors"
              >
                <ArrowLeft size={12} strokeWidth={1.6} aria-hidden="true" />
                <span>3D Overview</span>
              </RouterLink>
            </div>
            <ThemeSwitcher variant="pills" />
          </div>

          <div className="space-y-2 max-w-xl">
            <Heading level={1} type="display-1" weight="medium">
              Read-only AWS security auditing on Prowler JSON-OCSF
            </Heading>
            <Text type="large" color="secondary" display="block">
              Validate IAM role targets, run isolated Prowler scans, track remediation lifecycle across audits, and export CSV or PDF reports.
            </Text>
          </div>

          {/* Interactive Sample Posture Instrument */}
          <div className="ck-panel ck-instrument rounded-[14px] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--color-border)]">
              <div className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                <StatusDot variant="success" label="Sample posture preview" />
                <span>Sample posture readout (not live AWS data)</span>
              </div>

              <div className="inline-flex items-center rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-0.5">
                {PREVIEW_SCENARIOS.map((item) => {
                  const active = scenarioId === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setScenarioId(item.id)}
                      className={`relative rounded-[6px] px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                        active
                          ? "text-[var(--color-text-primary)]"
                          : "text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
                      }`}
                    >
                      {active && (
                        <motion.span
                          layoutId="login-preview-tab"
                          transition={{ duration: 0.2, ease: CK_EASE }}
                          className="absolute inset-0 rounded-[6px] bg-[var(--color-background-surface)] border border-[var(--color-border-emphasized)]"
                          aria-hidden="true"
                        />
                      )}
                      <span className="relative z-10">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center gap-5">
              <ScoreRing score={activeScenario.score} size={148} />

              <AnimatePresence mode="wait">
                <motion.div
                  key={activeScenario.id}
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ duration: 0.18, ease: CK_EASE }}
                  className="flex-1 min-w-0 space-y-2"
                >
                  {activeScenario.rows.map((item) => (
                    <div
                      key={item.id}
                      className="ck-well flex items-center justify-between gap-3 rounded-[8px] px-3 py-2"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span
                          className="h-2 w-2 rounded-full shrink-0"
                          style={{ backgroundColor: item.color }}
                          aria-hidden="true"
                        />
                        <span className="font-mono text-xs text-[var(--color-text-primary)] truncate">
                          {item.id}
                        </span>
                      </div>
                      <div className="flex items-center gap-2.5 shrink-0 font-mono text-xs tabular-nums">
                        <span className="text-[var(--color-text-secondary)]">{item.service}</span>
                        <span className="font-medium text-[var(--color-text-primary)]">
                          {item.status}
                        </span>
                      </div>
                    </div>
                  ))}
                </motion.div>
              </AnimatePresence>
            </div>

            <div className="pt-3 border-t border-[var(--color-border)] flex flex-wrap items-center justify-between gap-3 text-xs">
              <span className="text-[var(--color-text-secondary)]">{activeScenario.summary}</span>
              <span className="font-mono tabular-nums text-[var(--color-text-primary)]">
                Passed <AnimatedNumber value={activeScenario.passedWeight} /> · Failed{" "}
                <AnimatedNumber value={activeScenario.failedWeight} />
              </span>
            </div>
          </div>
        </div>

        {/* Right: Auth Panel */}
        <div className="lg:col-span-5 ck-panel rounded-[16px] p-6 sm:p-7 space-y-5">
          <div className="flex items-center justify-between gap-3">
            <div>
              <Heading level={2} weight="medium">
                {mode === "login" ? "Sign in" : "Create account"}
              </Heading>
              <Text size="xsm" color="secondary">
                {mode === "login"
                  ? "Access your AWS accounts and scan history"
                  : "Register a scoped analyst workspace"}
              </Text>
            </div>
            <Lock
              size={16}
              strokeWidth={1.5}
              className="text-[var(--color-icon-secondary)] shrink-0"
              aria-hidden="true"
            />
          </div>

          <SegmentedControl
            label="Authentication mode"
            layout="fill"
            value={mode}
            onChange={(next) => {
              setMode(next as "login" | "register");
              setError(null);
            }}
          >
            <SegmentedControlItem value="login" label="Sign in" />
            <SegmentedControlItem value="register" label="Create account" />
          </SegmentedControl>

          {error && <Banner status="error" title={error} />}

          <form onSubmit={handleSubmit} className="space-y-4">
            <AnimatePresence initial={false}>
              {mode === "register" && (
                <motion.div
                  key="full-name-field"
                  initial={{ opacity: 0, y: -4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ duration: 0.18, ease: CK_EASE }}
                >
                  <TextInput
                    label="Full name"
                    placeholder="Alex Morgan"
                    isRequired
                    value={fullName}
                    onChange={setFullName}
                  />
                </motion.div>
              )}
            </AnimatePresence>

            <TextInput
              type="email"
              label="Email address"
              placeholder="analyst@example.com"
              autoComplete="email"
              isRequired
              value={email}
              onChange={setEmail}
            />

            <TextInput
              type="password"
              label="Password"
              placeholder="Enter password"
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              description={
                mode === "register"
                  ? "8 to 72 characters with at least one letter and one digit"
                  : undefined
              }
              isRequired
              value={password}
              onChange={setPassword}
            />

            <Divider />

            <Button
              type="submit"
              variant="primary"
              size="lg"
              width="100%"
              isLoading={submitting}
              label={
                submitting
                  ? "Authenticating"
                  : mode === "login"
                  ? "Sign in"
                  : "Create account"
              }
              endContent={<ArrowRight size={16} strokeWidth={1.5} aria-hidden="true" />}
            />
          </form>
        </div>
      </div>
    </div>
  );
}
