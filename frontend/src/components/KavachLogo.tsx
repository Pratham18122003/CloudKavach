export function KavachLogo({ size = 32 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <defs>
        <linearGradient id="kavachCrest" x1="5" y1="3" x2="31" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--color-accent)" />
          <stop offset="100%" stopColor="var(--ck-accent-2, var(--color-accent))" />
        </linearGradient>
      </defs>
      <path
        d="M18 3L6 8V17.4C6 25.1 11.1 31.6 18 33.6C24.9 31.6 30 25.1 30 17.4V8L18 3Z"
        fill="var(--color-accent-muted)"
        stroke="url(#kavachCrest)"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path
        d="M18 8.5L10.5 11.7V17.6C10.5 22.6 13.7 27 18 28.5C22.3 27 25.5 22.6 25.5 17.6V11.7L18 8.5Z"
        fill="url(#kavachCrest)"
        fillOpacity="0.16"
        stroke="url(#kavachCrest)"
        strokeWidth="1.2"
        strokeLinejoin="round"
      />
      <path
        d="M13.8 18.2L16.5 21L22.5 15"
        stroke="var(--color-text-primary)"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
