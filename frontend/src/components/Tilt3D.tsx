import { useRef, type CSSProperties, type ReactNode } from "react";
import {
  motion,
  useMotionTemplate,
  useMotionValue,
  useReducedMotion,
  useSpring,
  useTransform,
} from "framer-motion";

interface Tilt3DProps {
  children: ReactNode;
  className?: string;
  style?: CSSProperties;
  baseRotateX?: number;
  baseRotateY?: number;
  maxTilt?: number;
  perspective?: number;
  scaleOnHover?: number;
  glare?: boolean;
}

/**
 * Interactive pointer-driven 3D perspective stage using Framer Motion springs.
 * Lifts the rotating content plane forward along +Z so tilted edges never dip
 * behind the perspective root during pointer hit-testing.
 */
export function Tilt3D({
  children,
  className = "",
  style,
  baseRotateX = 0,
  baseRotateY = 0,
  maxTilt = 6,
  perspective = 1250,
  scaleOnHover = 1,
  glare = true,
}: Tilt3DProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const prefersReduced = useReducedMotion();

  const rawX = useMotionValue(0);
  const rawY = useMotionValue(0);
  const hoverSpring = useSpring(0, { stiffness: 250, damping: 24 });

  const springConfig = { stiffness: 210, damping: 22, mass: 0.65 };
  const rotateX = useSpring(
    useTransform(rawY, [-0.5, 0.5], [baseRotateX + maxTilt, baseRotateX - maxTilt]),
    springConfig
  );
  const rotateY = useSpring(
    useTransform(rawX, [-0.5, 0.5], [baseRotateY - maxTilt, baseRotateY + maxTilt]),
    springConfig
  );
  const scale = useTransform(hoverSpring, [0, 1], [1, scaleOnHover]);

  const glareX = useSpring(useTransform(rawX, [-0.5, 0.5], [15, 85]), springConfig);
  const glareY = useSpring(useTransform(rawY, [-0.5, 0.5], [15, 85]), springConfig);
  const glareOpacity = useTransform(hoverSpring, [0, 1], [0.02, 0.11]);
  const glareBackground = useMotionTemplate`radial-gradient(560px circle at ${glareX}% ${glareY}%, var(--color-accent), transparent 64%)`;

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (prefersReduced || !ref.current) return;
    const rect = ref.current.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const px = (e.clientX - rect.left) / rect.width - 0.5;
    const py = (e.clientY - rect.top) / rect.height - 0.5;
    rawX.set(px);
    rawY.set(py);
  };

  const handleMouseEnter = () => {
    if (prefersReduced) return;
    hoverSpring.set(1);
  };

  const handleMouseLeave = () => {
    rawX.set(0);
    rawY.set(0);
    hoverSpring.set(0);
  };

  return (
    <div
      ref={ref}
      onMouseMove={handleMouseMove}
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
      className={className}
      style={{
        perspective: `${perspective}px`,
        transformStyle: "preserve-3d",
        ...style,
      }}
    >
      <motion.div
        style={{
          z: prefersReduced ? 0 : 48,
          rotateX: prefersReduced ? 0 : rotateX,
          rotateY: prefersReduced ? 0 : rotateY,
          scale: prefersReduced ? 1 : scale,
          transformStyle: "preserve-3d",
        }}
        className="relative w-full h-full will-change-transform"
      >
        {children}
        {glare && !prefersReduced && (
          <motion.div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 rounded-[inherit]"
            style={{
              opacity: glareOpacity,
              background: glareBackground,
            }}
          />
        )}
      </motion.div>
    </div>
  );
}
