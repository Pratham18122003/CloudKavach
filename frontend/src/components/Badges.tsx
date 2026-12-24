import { Badge } from "@astryxdesign/core/Badge";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";

interface BadgeProps {
  value: string;
}

const SEVERITY_BADGE_MAP: Record<
  string,
  { variant: "error" | "orange" | "warning" | "info" | "neutral"; label: string }
> = {
  critical: { variant: "error", label: "Critical" },
  high: { variant: "orange", label: "High" },
  medium: { variant: "warning", label: "Medium" },
  low: { variant: "info", label: "Low" },
  informational: { variant: "neutral", label: "Informational" },
};

export function SeverityBadge({ value }: BadgeProps) {
  const key = value.toLowerCase();
  const cfg = SEVERITY_BADGE_MAP[key] ?? { variant: "neutral", label: value };
  return <Badge label={cfg.label} variant={cfg.variant} />;
}

export function CheckStatusBadge({ value, muted }: { value: string; muted?: boolean }) {
  const label = muted ? "MUTED" : value.toUpperCase();
  if (label === "FAIL") {
    return <Badge label="FAIL" variant="error" />;
  }
  if (label === "PASS") {
    return (
      <span className="inline-flex items-center gap-2">
        <StatusDot variant="success" label="Pass" />
        <Text size="sm" weight="medium" color="primary">
          PASS
        </Text>
      </span>
    );
  }
  if (label === "MANUAL") {
    return (
      <span className="inline-flex items-center gap-2">
        <StatusDot variant="warning" label="Manual" />
        <Text size="sm" weight="medium" color="secondary">
          MANUAL
        </Text>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2">
      <StatusDot variant="neutral" label="Muted" />
      <Text size="sm" color="secondary">
        MUTED
      </Text>
    </span>
  );
}

export function ScanStatusBadge({ value }: BadgeProps) {
  const key = value.toLowerCase();
  if (key === "running" || key === "queued") {
    return (
      <span className="inline-flex items-center gap-2">
        <StatusDot
          variant={key === "running" ? "accent" : "warning"}
          isPulsing
          label={value}
        />
        <Text size="sm" weight="medium" color="primary">
          {key === "running" ? "Running" : "Queued"}
        </Text>
      </span>
    );
  }
  if (key === "failed") {
    return <Badge label="Failed" variant="error" />;
  }
  if (key === "completed") {
    return (
      <span className="inline-flex items-center gap-2">
        <StatusDot variant="success" label="Completed" />
        <Text size="sm" weight="medium" color="primary">
          Completed
        </Text>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2">
      <StatusDot variant="neutral" label={value} />
      <Text size="sm" color="secondary">
        {value}
      </Text>
    </span>
  );
}

export function WorkflowStatusBadge({ value }: BadgeProps) {
  const key = value.toLowerCase();
  const label =
    key === "in_progress"
      ? "In progress"
      : key === "accepted_risk"
      ? "Accepted risk"
      : key.charAt(0).toUpperCase() + key.slice(1);

  const variant: "error" | "warning" | "success" | "neutral" =
    key === "open"
      ? "error"
      : key === "in_progress"
      ? "warning"
      : key === "resolved"
      ? "success"
      : "neutral";

  return (
    <span className="inline-flex items-center gap-2">
      <StatusDot variant={variant} label={label} />
      <Text size="sm" weight="medium" color={key === "accepted_risk" ? "secondary" : "primary"}>
        {label}
      </Text>
    </span>
  );
}
