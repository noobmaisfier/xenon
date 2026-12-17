import { useId } from "react";

interface XenonLogoProps {
  className?: string;
}

/** Brand emblem ("Xenon Plasma") with scoped SVG gradient and glow filter IDs. */
export function XenonLogo({ className = "h-9 w-9" }: XenonLogoProps) {
  const uid = useId().replace(/:/g, "");
  const leftId = `xenon-arc-l-${uid}`;
  const rightId = `xenon-arc-r-${uid}`;
  const glowId = `xenon-glow-${uid}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 120 120"
      role="img"
      aria-label="Logo Xenon Plasma"
      className={className}
    >
      <defs>
        <linearGradient id={leftId} x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="100%" stopColor="#818CF8" />
        </linearGradient>
        <linearGradient id={rightId} x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#A78BFA" />
          <stop offset="100%" stopColor="#22D3EE" />
        </linearGradient>
        <filter id={glowId} x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="3.5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>
      <circle cx="60" cy="60" r="56" fill="#070B14" stroke="#1E293B" strokeWidth="2" />
      <g filter={`url(#${glowId})`}>
        <path
          d="M 30 28 Q 60 60 30 92"
          fill="none"
          stroke={`url(#${leftId})`}
          strokeWidth="9"
          strokeLinecap="round"
        />
        <path
          d="M 90 28 Q 60 60 90 92"
          fill="none"
          stroke={`url(#${rightId})`}
          strokeWidth="9"
          strokeLinecap="round"
        />
        <path
          d="M 60 51 L 62.2 57.8 L 69 60 L 62.2 62.2 L 60 69 L 57.8 62.2 L 51 60 L 57.8 57.8 Z"
          fill="#F0F9FF"
        />
      </g>
    </svg>
  );
}
