export function KavachLogo({ size = 28 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M16 3L5.5 7.4V15.6C5.5 22.3 10 27.9 16 29.5C22 27.9 26.5 22.3 26.5 15.6V7.4L16 3Z"
        fill="var(--color-accent-muted)"
        stroke="var(--color-accent)"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M11.8 16.4L14.6 19.2L20.4 13.4"
        stroke="var(--color-text-primary)"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
