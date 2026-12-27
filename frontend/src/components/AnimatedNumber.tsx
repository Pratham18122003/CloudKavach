import { useEffect, useRef, useState } from "react";
import { animate } from "framer-motion";
import { CK_EASE } from "../lib/motion";

interface AnimatedNumberProps {
  value: number;
  decimals?: number;
  suffix?: string;
  prefix?: string;
}

export function AnimatedNumber({
  value,
  decimals = 0,
  suffix = "",
  prefix = "",
}: AnimatedNumberProps) {
  const prevRef = useRef<number>(0);
  const [display, setDisplay] = useState<number>(value);

  useEffect(() => {
    const start = prevRef.current;
    prevRef.current = value;
    const controls = animate(start, value, {
      duration: 0.55,
      ease: CK_EASE,
      onUpdate: (latest) => setDisplay(latest),
    });
    return () => controls.stop();
  }, [value]);

  return (
    <span className="tabular-nums">
      {prefix}
      {decimals > 0 ? display.toFixed(decimals) : Math.round(display)}
      {suffix}
    </span>
  );
}
