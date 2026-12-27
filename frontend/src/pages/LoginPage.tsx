import { useState, type FormEvent } from "react";
import { ArrowRight, Lock } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { ApiError } from "../api/client";
import { KavachLogo } from "../components/KavachLogo";
import { ScoreRing } from "../components/ScoreRing";
import { ThemeSwitcher } from "../components/ThemeSwitcher";
import { useAuth } from "../context/AuthContext";
import { CK_EASE } from "../lib/motion";

const SAMPLE_CHECKS = [
  {
    id: "s3_bucket_level_public_access_block",
    service: "s3",
    severity: "Critical",
    status: "FAIL",
    color: "#e5484d",
  },
  {
    id: "sqs_queue_https_only_policy",
    service: "sqs",
    severity: "High",
    status: "FAIL",
    color: "#d97706",
  },
  {
    id: "iam_root_hardware_mfa_enabled",
    service: "iam",
    severity: "Critical",
    status: "PASS",
    color: "#4cc38a",
  },
];

const SCORE_WEIGHTS = [
  { label: "Critical", weight: "10", color: "#e5484d" },
  { label: "High", weight: "6", color: "#d97706" },
  { label: "Medium", weight: "3", color: "#f59e0b" },
  { label: "Low", weight: "1", color: "#38bdf8" },
];

export function LoginPage() {
  const { login, register } = useAuth();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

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
      <motion.div
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.36, ease: CK_EASE }}
        className="w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center"
      >
        {/* Left: Product Context & Live Posture Preview */}
        <div className="lg:col-span-7 space-y-6">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <KavachLogo size={32} />
              <span className="text-lg font-medium tracking-tight text-[var(--color-text-primary)]">
                CloudKavach
              </span>
            </div>
            <ThemeSwitcher variant="pills" />
          </div>

          <div className="space-y-2 max-w-xl">
            <Heading level={1} type="display-1" weight="medium">
              Read-only AWS security auditing on Prowler JSON-OCSF
            </Heading>
            <Text type="large" color="secondary" display="block">
              Validate IAM role targets, queue isolated Prowler scans, track finding lifecycle across audits, and export CSV or PDF reports.
            </Text>
          </div>

          {/* Real Product Instrument Preview */}
          <div className="ck-panel rounded-[14px] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[var(--color-border)]">
              <div className="inline-flex items-center gap-2 text-xs text-[var(--color-text-secondary)]">
                <StatusDot variant="success" label="Read-only AWS STS" />
                <span>Sample posture readout</span>
              </div>
              <span className="font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
                prowler-ocsf · exit 0 / 3
              </span>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center gap-5">
              <ScoreRing score={84.6} size={136} />

              <div className="flex-1 min-w-0 space-y-2">
                {SAMPLE_CHECKS.map((item) => (
                  <div
                    key={item.id}
                    className="flex items-center justify-between gap-3 rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] px-3 py-2"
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
                      <span className="text-[var(--color-text-primary)] font-medium">
                        {item.status}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="pt-3 border-t border-[var(--color-border)] flex flex-wrap items-center justify-between gap-3 text-xs">
              <span className="text-[var(--color-text-secondary)]">
                Custom weighted formula: passed / (passed + failed)
              </span>
              <div className="flex flex-wrap items-center gap-4">
                {SCORE_WEIGHTS.map((item) => (
                  <span key={item.label} className="inline-flex items-center gap-1.5">
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: item.color }}
                      aria-hidden="true"
                    />
                    <span className="text-[var(--color-text-secondary)]">{item.label}</span>
                    <span className="font-mono font-medium tabular-nums text-[var(--color-text-primary)]">
                      {item.weight}
                    </span>
                  </span>
                ))}
              </div>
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
      </motion.div>
    </div>
  );
}
