import { useEffect, useMemo, useState, type FormEvent, type KeyboardEvent } from "react";
import { ArrowLeft, ArrowRight, Check, Eye, EyeOff, Lock, ShieldCheck } from "lucide-react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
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
import { Tilt3D } from "../components/Tilt3D";
import { useAuth } from "../context/AuthContext";
import { CK_EASE } from "../lib/motion";

type PreviewScenarioId = "baseline" | "finops" | "drift";

interface PreviewScenario {
  id: PreviewScenarioId;
  label: string;
  ringLabel: string;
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

const RESERVED_TLDS = new Set(["local", "localhost", "invalid", "internal", "test"]);
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const PREVIEW_SCENARIOS: PreviewScenario[] = [
  {
    id: "baseline",
    label: "Posture baseline",
    ringLabel: "Posture index",
    score: 84.6,
    passedWeight: 132,
    failedWeight: 24,
    summary: "Prowler OCSF · Weights 10 / 6 / 3 / 1",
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
        color: "#10b981",
      },
      {
        id: "cloudtrail_multi_region_enabled",
        service: "cloudtrail",
        severity: "High",
        status: "PASS",
        color: "#10b981",
      },
    ],
  },
  {
    id: "finops",
    label: "FinOps waste",
    ringLabel: "Tag compliance",
    score: 57.1,
    passedWeight: 8,
    failedWeight: 6,
    summary: "Heuristic ~$245.05/mo savings across 3 regions",
    rows: [
      {
        id: "finops_ec2_idle_instance (m5.large)",
        service: "ec2",
        severity: "High",
        status: "~$35/mo",
        color: "#f59e0b",
      },
      {
        id: "finops_ebs_unattached_volume (400 GiB)",
        service: "ebs",
        severity: "High",
        status: "~$40/mo",
        color: "#e5484d",
      },
      {
        id: "finops_ebs_gp2_migration (600 GiB)",
        service: "ebs",
        severity: "Medium",
        status: "~$12/mo",
        color: "#10b981",
      },
    ],
  },
  {
    id: "drift",
    label: "Drift delta",
    ringLabel: "Custom posture",
    score: 96.4,
    passedWeight: 162,
    failedWeight: 6,
    summary: "Scan comparison · +11.8% vs baseline · 2 fixed",
    rows: [
      {
        id: "s3_bucket_level_public_access_block",
        service: "s3",
        severity: "Critical",
        status: "FIXED",
        color: "#10b981",
      },
      {
        id: "sqs_queue_policy_https_enforced",
        service: "sqs",
        severity: "High",
        status: "FIXED",
        color: "#10b981",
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
  const prefersReduced = useReducedMotion();
  const [searchParams] = useSearchParams();
  const initialMode = searchParams.get("mode") === "register" ? "register" : "login";

  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [scenarioId, setScenarioId] = useState<PreviewScenarioId>("baseline");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLockOn, setCapsLockOn] = useState(false);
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

  const emailValidationHint = useMemo(() => {
    const trimmed = email.trim().toLowerCase();
    if (!trimmed) return null;
    if (!EMAIL_PATTERN.test(trimmed)) {
      return "Enter a valid email address (for example analyst@example.com).";
    }
    const tld = trimmed.split(".").pop() ?? "";
    if (RESERVED_TLDS.has(tld)) {
      return `Reserved domain '.${tld}' cannot be used; enter a standard domain email.`;
    }
    return null;
  }, [email]);

  const passwordRules = useMemo(() => {
    const utf8Bytes = new TextEncoder().encode(password).length;
    const lenOk = password.length >= 8 && utf8Bytes <= 72;
    const hasLetter = /[A-Za-z]/.test(password);
    const hasDigit = /\d/.test(password);
    const passedCount = [lenOk, hasLetter, hasDigit].filter(Boolean).length;
    return { lenOk, hasLetter, hasDigit, passedCount };
  }, [password]);

  const canSubmit = useMemo(() => {
    if (submitting || emailValidationHint || !email.trim() || !password) return false;
    if (mode === "register") {
      if (fullName.trim().length < 2) return false;
      return passwordRules.lenOk && passwordRules.hasLetter && passwordRules.hasDigit;
    }
    return true;
  }, [submitting, emailValidationHint, email, password, mode, fullName, passwordRules]);

  const handlePasswordKey = (e: KeyboardEvent<HTMLInputElement>) => {
    setCapsLockOn(e.getModifierState("CapsLock"));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    const trimmedName = fullName.trim();

    if (emailValidationHint) {
      setError(emailValidationHint);
      return;
    }
    if (mode === "register") {
      if (trimmedName.length < 2) {
        setError("Full name must contain at least 2 characters.");
        return;
      }
      if (!passwordRules.lenOk || !passwordRules.hasLetter || !passwordRules.hasDigit) {
        setError("Password must be 8–72 characters and include both a letter and a number.");
        return;
      }
    }

    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(trimmedEmail, password);
      } else {
        await register(trimmedEmail, trimmedName, password);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="ck-shell min-h-screen relative overflow-hidden flex items-center justify-center px-4 py-10 sm:px-8">
      {/* Subtle 3D receding architectural grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-[440px] ck-grid-horizon opacity-35"
      />

      <div className="relative w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
        {/* Left: Product Context & Interactive 3D Sample Instrument */}
        <motion.div
          initial={prefersReduced ? false : { opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.42, ease: CK_EASE }}
          className="lg:col-span-7 space-y-6"
        >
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
              Read-only AWS security and FinOps telemetry console
            </Heading>
            <Text type="large" color="secondary" display="block">
              Validate IAM role targets, dispatch Prowler OCSF worker scans, quantify cloud waste heuristics, and export formula-safe CSV or PDF reports.
            </Text>
          </div>

          {/* 3D Interactive Sample Posture Instrument */}
          <Tilt3D baseRotateX={0} baseRotateY={2} maxTilt={4} scaleOnHover={1} perspective={1250}>
            <div
              className="relative ck-panel ck-instrument rounded-[16px] p-5 space-y-4 shadow-2xl"
              style={{ transformStyle: "preserve-3d" }}
            >
              {!prefersReduced && (
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 overflow-hidden rounded-[inherit]"
                >
                  <div
                    className="ck-scan-beam h-10 w-full opacity-15"
                    style={{
                      background:
                        "linear-gradient(to bottom, transparent, var(--color-accent), transparent)",
                    }}
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--color-border)]">
                <div className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                  <StatusDot variant="success" label="Sample posture preview" />
                  <span>Sample readout (not live AWS)</span>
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

              <div
                style={{ transform: "translateZ(24px)" }}
                className="flex flex-col sm:flex-row sm:items-center gap-5"
              >
                <ScoreRing
                  score={activeScenario.score}
                  size={146}
                  label={activeScenario.ringLabel}
                />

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

              {/* Floating Security Pill */}
              <div
                style={{ transform: "translateZ(46px)" }}
                className="hidden sm:inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3 py-1.5 text-xs text-[var(--color-text-secondary)] shadow-lg"
              >
                <ShieldCheck
                  size={14}
                  strokeWidth={1.6}
                  className="text-[var(--color-icon-accent)]"
                  aria-hidden="true"
                />
                <span className="font-mono">STS AssumeRole · Zero stored keys · Per-user JWT</span>
              </div>
            </div>
          </Tilt3D>
        </motion.div>

        {/* Right: Optimized 3D Auth Vault Panel */}
        <motion.div
          initial={prefersReduced ? false : { opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.48, delay: 0.08, ease: CK_EASE }}
          className="lg:col-span-5"
        >
          <div className="ck-panel ck-instrument rounded-[16px] p-6 sm:p-7 space-y-5 shadow-2xl">
            <div className="flex items-center justify-between gap-3">
              <div>
                <Heading level={2} weight="medium">
                  {mode === "login" ? "Sign in" : "Create account"}
                </Heading>
                <Text size="xsm" color="secondary">
                  {mode === "login"
                    ? "Access your AWS accounts, FinOps audits, and scan history"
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
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                    transition={{ duration: 0.2, ease: CK_EASE }}
                    className="overflow-hidden"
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

              <div className="space-y-1">
                <TextInput
                  type="email"
                  label="Email address"
                  placeholder="analyst@example.com"
                  autoComplete="email"
                  isRequired
                  value={email}
                  onChange={setEmail}
                />
                {emailValidationHint && (
                  <div className="font-mono text-[11px] text-[var(--color-text-error)]">
                    {emailValidationHint}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-end -mb-1">
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 text-xs text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] transition-colors cursor-pointer"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? (
                      <>
                        <EyeOff size={13} strokeWidth={1.6} aria-hidden="true" />
                        <span>Hide password</span>
                      </>
                    ) : (
                      <>
                        <Eye size={13} strokeWidth={1.6} aria-hidden="true" />
                        <span>Show password</span>
                      </>
                    )}
                  </button>
                </div>

                <TextInput
                  type={showPassword ? "text" : "password"}
                  label="Password"
                  placeholder="Enter password"
                  autoComplete={mode === "login" ? "current-password" : "new-password"}
                  isRequired
                  value={password}
                  onChange={setPassword}
                  onKeyDown={handlePasswordKey}
                  onKeyUp={handlePasswordKey}
                />

                {capsLockOn && (
                  <div className="font-mono text-[11px] text-[#f59e0b]">
                    Caps Lock is active
                  </div>
                )}

                {mode === "register" && (
                  <div className="rounded-[10px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-3 space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-[var(--color-text-secondary)]">Password policy</span>
                      <span className="font-mono tabular-nums text-[var(--color-text-primary)]">
                        {passwordRules.passedCount}/3 met
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-[var(--color-track)] overflow-hidden">
                      <motion.div
                        animate={{ width: `${(passwordRules.passedCount / 3) * 100}%` }}
                        transition={{ duration: 0.24, ease: CK_EASE }}
                        className="h-full rounded-full"
                        style={{
                          backgroundColor:
                            passwordRules.passedCount === 3
                              ? "#10b981"
                              : passwordRules.passedCount >= 2
                              ? "#f59e0b"
                              : "#e5484d",
                        }}
                      />
                    </div>
                    <div className="grid grid-cols-3 gap-1.5 text-[11px] font-mono">
                      {[
                        { ok: passwordRules.lenOk, label: "8–72 chars" },
                        { ok: passwordRules.hasLetter, label: "Letter (a–z)" },
                        { ok: passwordRules.hasDigit, label: "Digit (0–9)" },
                      ].map((rule) => (
                        <span
                          key={rule.label}
                          className={`inline-flex items-center gap-1 ${
                            rule.ok
                              ? "text-[#10b981]"
                              : "text-[var(--color-text-secondary)]"
                          }`}
                        >
                          <Check size={11} strokeWidth={2} aria-hidden="true" />
                          <span>{rule.label}</span>
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <Divider />

              <Button
                type="submit"
                variant="primary"
                size="lg"
                width="100%"
                isLoading={submitting}
                isDisabled={!canSubmit}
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
        </motion.div>
      </div>
    </div>
  );
}
