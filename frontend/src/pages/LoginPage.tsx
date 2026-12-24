import { useState, type FormEvent } from "react";
import { ArrowRight, CheckCircle2, Lock, ShieldCheck } from "lucide-react";
import { motion } from "framer-motion";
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
import { ThemeSwitcher } from "../components/ThemeSwitcher";
import { useAuth } from "../context/AuthContext";

const PIPELINE_STEPS = [
  {
    step: "01",
    title: "Read-only STS validation",
    detail: "CLI profile or IAM Role ARN with external ID",
  },
  {
    step: "02",
    title: "Isolated scan worker",
    detail: "Single-active-scan lock & fixed binary args",
  },
  {
    step: "03",
    title: "Prowler JSON-OCSF",
    detail: "Weighted posture score, diff & reports",
  },
];

const SCORE_WEIGHTS = [
  { label: "Critical", weight: "10", color: "#ef4444" },
  { label: "High", weight: "6", color: "#f97316" },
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
    <div className="ck-atmosphere min-h-screen flex items-center justify-center px-4 py-10 sm:px-8">
      <div className="w-full max-w-6xl grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
        {/* Left: Brand & Telemetry Showcase */}
        <motion.div
          initial={{ opacity: 0, x: -16 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
          className="lg:col-span-7 space-y-6"
        >
          <div className="inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-accent-muted)] px-3 py-1 text-xs font-medium text-[var(--color-text-accent)]">
            <StatusDot variant="success" isPulsing label="Read-only AWS posture console" />
            <span>Built on Prowler JSON-OCSF · Zero AWS Writes</span>
          </div>

          <div className="flex items-center gap-4">
            <div className="relative shrink-0">
              <div
                className="absolute -inset-2 rounded-full border border-dashed border-[var(--color-accent)]/40 animate-ck-reticle pointer-events-none"
                aria-hidden="true"
              />
              <KavachLogo size={54} />
            </div>
            <div>
              <Heading level={1} type="display-1" weight="medium">
                CloudKavach
              </Heading>
              <Text type="large" color="secondary" display="block">
                Intelligent AWS security auditing, drift comparison, and weighted posture armor.
              </Text>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {PIPELINE_STEPS.map((item, idx) => (
              <motion.div
                key={item.step}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                whileHover={{ y: -2 }}
                transition={{ delay: 0.1 + idx * 0.07, duration: 0.32, ease: [0.22, 1, 0.36, 1] }}
                className="ck-panel ck-panel-interactive rounded-[12px] p-4 space-y-2"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-medium tabular-nums text-[var(--color-accent)]">
                    {item.step}
                  </span>
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.6}
                    className="text-[var(--ck-accent-2,var(--color-accent))]"
                    aria-hidden="true"
                  />
                </div>
                <div className="text-sm font-medium text-[var(--color-text-primary)]">
                  {item.title}
                </div>
                <div className="text-xs text-[var(--color-text-secondary)] leading-relaxed">
                  {item.detail}
                </div>
              </motion.div>
            ))}
          </div>

          {/* Weighted Score Spec Strip */}
          <div className="ck-panel rounded-[12px] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs font-medium text-[var(--color-text-secondary)]">
              CloudKavach weighted model
            </span>
            <div className="flex flex-wrap items-center gap-4">
              {SCORE_WEIGHTS.map((item) => (
                <div key={item.label} className="inline-flex items-center gap-1.5 text-xs">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: item.color }}
                    aria-hidden="true"
                  />
                  <span className="text-[var(--color-text-secondary)]">{item.label}</span>
                  <span className="font-mono font-medium tabular-nums text-[var(--color-text-primary)]">
                    ×{item.weight}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <Text size="xsm" color="secondary" display="block">
              Select workspace palette
            </Text>
            <ThemeSwitcher variant="pills" />
          </div>
        </motion.div>

        {/* Right: Elevated Auth Card */}
        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
          className="lg:col-span-5 ck-panel ck-hero-beam rounded-[16px] p-6 sm:p-8 space-y-5"
        >
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <ShieldCheck size={20} strokeWidth={1.6} className="text-[var(--color-accent)]" aria-hidden="true" />
              <div>
                <Heading level={2} weight="medium">
                  {mode === "login" ? "Sign in to CloudKavach" : "Create analyst account"}
                </Heading>
                <Text size="xsm" color="secondary">
                  {mode === "login"
                    ? "Access scoped AWS accounts and audit telemetry"
                    : "Register a scoped analyst workspace"}
                </Text>
              </div>
            </div>
            <Lock size={16} strokeWidth={1.5} className="text-[var(--color-icon-secondary)] shrink-0" aria-hidden="true" />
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
            {mode === "register" && (
              <TextInput
                label="Full name"
                placeholder="Alex Morgan"
                isRequired
                value={fullName}
                onChange={setFullName}
              />
            )}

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
              endContent={<ArrowRight size={16} strokeWidth={1.6} aria-hidden="true" />}
            />
          </form>
        </motion.div>
      </div>
    </div>
  );
}
