/** Calibrated motion constants shared across CloudKavach. */

export const CK_EASE = [0.22, 1, 0.36, 1] as const;

export const CK_TRANSITION_FEEDBACK = {
  duration: 0.16,
  ease: CK_EASE,
};

export const CK_TRANSITION_ENTER = {
  duration: 0.32,
  ease: CK_EASE,
};

export function ckStagger(index: number, baseDelay = 0.04) {
  return {
    duration: 0.3,
    delay: Math.min(index, 5) * baseDelay,
    ease: CK_EASE,
  };
}
