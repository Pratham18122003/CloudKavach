import { useEffect, useMemo, useRef, useState } from "react";
import { animate, motion } from "framer-motion";
import { CK_EASE } from "../lib/motion";

interface ScoreRingProps {
  score: number | null;
  size?: number;
}

const DIAL_TICKS = 60;

export function ScoreRing({ score, size = 152 }: ScoreRingProps) {
  const strokeWidth = 8;
  const center = size / 2;
  const tickOuter = size / 2 - 4;
  const tickInnerMajor = tickOuter - 6;
  const tickInnerMinor = tickOuter - 3.5;
  const radius = tickInnerMajor - 10;

  const clampedScore = score !== null ? Math.max(0, Math.min(100, score)) : 0;
  const ratio = clampedScore / 100;
  const prevScoreRef = useRef<number>(0);
  const [animatedScore, setAnimatedScore] = useState<number>(clampedScore);

  useEffect(() => {
    if (score === null) return;
    const start = prevScoreRef.current;
    prevScoreRef.current = clampedScore;
    const controls = animate(start, clampedScore, {
      duration: 0.75,
      ease: CK_EASE,
      onUpdate: (latest) => setAnimatedScore(latest),
    });
    return () => controls.stop();
  }, [score, clampedScore]);

  const ticks = useMemo(() => {
    return Array.from({ length: DIAL_TICKS }, (_, idx) => {
      const angleDeg = (idx / DIAL_TICKS) * 360 - 90;
      const rad = (angleDeg * Math.PI) / 180;
      const isMajor = idx % 5 === 0;
      const inner = isMajor ? tickInnerMajor : tickInnerMinor;
      return {
        idx,
        progress: idx / DIAL_TICKS,
        isMajor,
        x1: center + Math.cos(rad) * inner,
        y1: center + Math.sin(rad) * inner,
        x2: center + Math.cos(rad) * tickOuter,
        y2: center + Math.sin(rad) * tickOuter,
      };
    });
  }, [center, tickInnerMajor, tickInnerMinor, tickOuter]);

  const activeTickLimit = animatedScore / 100;

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
    >
      <svg width={size} height={size} className="relative" aria-hidden="true">
        {/* Calibrated 60-tick telemetry bezel */}
        <g>
          {ticks.map((t) => {
            const isLit = score !== null && t.progress <= activeTickLimit;
            return (
              <line
                key={t.idx}
                x1={t.x1}
                y1={t.y1}
                x2={t.x2}
                y2={t.y2}
                stroke={
                  isLit
                    ? "var(--color-accent)"
                    : t.isMajor
                    ? "var(--color-border-emphasized)"
                    : "var(--color-border)"
                }
                strokeWidth={t.isMajor ? 1.5 : 1}
                strokeLinecap="round"
              />
            );
          })}
        </g>

        {/* Recessed circular track */}
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke="var(--color-track)"
          strokeWidth={strokeWidth}
        />

        {/* Score sweep */}
        <g transform={`rotate(-90 ${center} ${center})`}>
          {score !== null ? (
            <motion.circle
              cx={center}
              cy={center}
              r={radius}
              fill="none"
              stroke="var(--color-accent)"
              strokeWidth={strokeWidth}
              strokeLinecap="round"
              initial={{ pathLength: 0 }}
              animate={{ pathLength: ratio }}
              transition={{ duration: 0.75, ease: CK_EASE }}
            />
          ) : (
            <circle
              cx={center}
              cy={center}
              r={radius}
              fill="none"
              stroke="var(--color-border-emphasized)"
              strokeWidth={strokeWidth}
              strokeDasharray="6 8"
            />
          )}
        </g>
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-2xl font-medium tracking-tight tabular-nums text-[var(--color-text-primary)]">
          {score !== null ? `${animatedScore.toFixed(1)}%` : "N/A"}
        </span>
        <span className="text-xs text-[var(--color-text-secondary)] mt-0.5">
          {score !== null ? "Posture score" : "No scan data"}
        </span>
      </div>
    </div>
  );
}
