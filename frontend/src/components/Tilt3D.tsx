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
  maxTilt?: number;
  perspective?: number;
  scaleOnHover?: number;
  glare?: boolean;
}

/**
 * Interactive pointer-driven 3D perspective stage using Framer Motion springs.
 * Child nodes can specify `transform: translateZ(...)` for physical parallax depth.
 */
export function Tilt3D({
  children,
  className = "",
  style,
  maxTilt = 7,
  perspective = 1200,
  scaleOnHover = 1.01,
  glare = true,
}: Tilt3DProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const prefersReduced = useReducedMotion();

  const rawX = useMotionValue(0);
  const rawY = useMotionValue(0);
  const hoverSpring = useSpring(0, { stiffness: 260, damping: 26 });

  const springConfig = { stiffness: 220, damping: 24, mass: 0.6 };
  const rotateX = useSpring(useTransform(rawY, [-0.5, 0.5], [maxTilt, -maxTilt]), springConfig);
  const rotateY = useSpring(useTransform(rawX, [-0.5, 0.5], [-maxTilt, maxTilt]), springConfig);
  const scale = useTransform(hoverSpring, [0, 1], [1, scaleOnHover]);

  const glareX = useSpring(useTransform(rawX, [-0.5, 0.5], [15, 85]), springConfig);
  const glareY = useSpring(useTransform(rawY, [-0.5, 0.5], [15, 85]), springConfig);
  const glareOpacity = useTransform(hoverSpring, [0, 1], [0, 0.08]);
  const glareBackground = useMotionTemplate`radial-gradient(520px circle at ${glareX}% ${glareY}%, var(--color-accent), transparent 65%)`;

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
