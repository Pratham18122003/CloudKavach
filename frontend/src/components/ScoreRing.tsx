import { useEffect, useState } from "react";
import { animate, motion } from "framer-motion";

interface ScoreRingProps {
  score: number | null;
  size?: number;
}

export function ScoreRing({ score, size = 152 }: ScoreRingProps) {
  const strokeWidth = 10;
  const radius = (size - strokeWidth * 2 - 12) / 2;
  const center = size / 2;
  const ratio = score !== null ? Math.max(0, Math.min(100, score)) / 100 : 0;
  const [animatedScore, setAnimatedScore] = useState(score ?? 0);

  useEffect(() => {
    if (score === null) return;
    const controls = animate(0, score, {
      duration: 0.9,
      ease: [0.22, 1, 0.36, 1],
      onUpdate: (latest) => setAnimatedScore(latest),
    });
    return () => controls.stop();
  }, [score]);

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
    >
      <div
        className="absolute inset-4 rounded-full blur-xl opacity-45 pointer-events-none"
        style={{ background: "radial-gradient(circle, var(--ck-aura-1), transparent 72%)" }}
        aria-hidden="true"
      />

      <svg width={size} height={size} className="-rotate-90 relative" aria-hidden="true">
        <defs>
          <linearGradient id="ckRingGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="var(--color-accent)" />
            <stop offset="100%" stopColor="var(--ck-accent-2, var(--color-accent))" />
          </linearGradient>
        </defs>

        {/* Rotating outer telemetry reticle */}
        <g className="animate-ck-reticle" style={{ transformOrigin: `${center}px ${center}px` }}>
          <circle
            cx={center}
            cy={center}
            r={radius + 9}
            fill="none"
            stroke="var(--color-border-emphasized)"
            strokeWidth={1.25}
            strokeDasharray="2 8"
          />
          <circle
            cx={center + radius + 9}
            cy={center}
            r={2}
            fill="var(--color-accent)"
          />
        </g>

        {/* Recessed Track */}
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke="var(--color-track)"
          strokeWidth={strokeWidth}
        />

        {score !== null ? (
          <motion.circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke="url(#ckRingGrad)"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            initial={{ pathLength: 0 }}
            animate={{ pathLength: ratio }}
            transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }}
          />
        ) : (
          <motion.circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke="var(--color-accent)"
            strokeWidth={strokeWidth}
            strokeDasharray="10 10"
            initial={{ opacity: 0.3 }}
            animate={{ opacity: [0.3, 0.75, 0.3] }}
            transition={{ duration: 2.4, repeat: Infinity, ease: "easeInOut" }}
          />
        )}
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-2xl sm:text-[26px] font-semibold tracking-tight tabular-nums text-[var(--color-text-primary)]">
          {score !== null ? `${animatedScore.toFixed(1)}%` : "N/A"}
        </span>
        <span className="text-[11px] font-medium text-[var(--color-text-secondary)] mt-0.5">
          {score !== null ? "Kavach score" : "Pending scan"}
        </span>
      </div>
    </div>
  );
}
