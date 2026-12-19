import type { JSX } from "@solidjs/web";

type P = { class?: string };

function Svg(props: P & { children: JSX.Element }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
      class={props.class}
    >
      {props.children}
    </svg>
  );
}

export const IconCheck = (p: P) => (
  <Svg class={p.class}>
    <path d="M20 6 9 17l-5-5" />
  </Svg>
);
export const IconPause = (p: P) => (
  <Svg class={p.class}>
    <path d="M9 5v14M15 5v14" />
  </Svg>
);
export const IconSyncOff = (p: P) => (
  <Svg class={p.class}>
    <path d="M4 9h13l-3-3M20 15H7l3 3" />
  </Svg>
);
export const IconAlert = (p: P) => (
  <Svg class={p.class}>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 7.5v5.5M12 16.5h.01" />
  </Svg>
);
export const IconUnlinked = (p: P) => (
  <Svg class={p.class}>
    <circle cx="12" cy="12" r="8" stroke-dasharray="3 3.3" />
  </Svg>
);
export const IconExternal = (p: P) => (
  <Svg class={p.class}>
    <path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" />
  </Svg>
);
export const IconChevron = (p: P) => (
  <Svg class={p.class}>
    <path d="m9 6 6 6-6 6" />
  </Svg>
);
export const IconChevronDown = (p: P) => (
  <Svg class={p.class}>
    <path d="m6 9 6 6 6-6" />
  </Svg>
);
export const IconMore = (p: P) => (
  <Svg class={p.class}>
    <circle cx="5" cy="12" r="1.2" />
    <circle cx="12" cy="12" r="1.2" />
    <circle cx="19" cy="12" r="1.2" />
  </Svg>
);
export const IconRefresh = (p: P) => (
  <Svg class={p.class}>
    <path d="M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16M20 20v-4h-4" />
  </Svg>
);
export const IconCopy = (p: P) => (
  <Svg class={p.class}>
    <rect x="8" y="8" width="12" height="12" rx="2" />
    <path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" />
  </Svg>
);
export const IconEye = (p: P) => (
  <Svg class={p.class}>
    <path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7-9.5-7-9.5-7Z" />
    <circle cx="12" cy="12" r="3" />
  </Svg>
);
export const IconEyeOff = (p: P) => (
  <Svg class={p.class}>
    <path d="M3 3l18 18M10.6 5.1A9.6 9.6 0 0 1 12 5c6 0 9.5 7 9.5 7a17 17 0 0 1-2.6 3.5M6.6 6.6C3.9 8.3 2.5 12 2.5 12S6 19 12 19a9.4 9.4 0 0 0 4.4-1.1M9.9 9.9a3 3 0 0 0 4.2 4.2" />
  </Svg>
);
export const IconKey = (p: P) => (
  <Svg class={p.class}>
    <circle cx="8" cy="15" r="4" />
    <path d="m11 12 9-9M17 6l3 3M14 9l2 2" />
  </Svg>
);
export const IconSun = (p: P) => (
  <Svg class={p.class}>
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
  </Svg>
);
export const IconMoon = (p: P) => (
  <Svg class={p.class}>
    <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z" />
  </Svg>
);
export const IconMonitor = (p: P) => (
  <Svg class={p.class}>
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4" />
  </Svg>
);
export const IconSearch = (p: P) => (
  <Svg class={p.class}>
    <circle cx="11" cy="11" r="6.5" />
    <path d="m20 20-4.2-4.2" />
  </Svg>
);
export const IconX = (p: P) => (
  <Svg class={p.class}>
    <path d="M18 6 6 18M6 6l12 12" />
  </Svg>
);
export const IconInfo = (p: P) => (
  <Svg class={p.class}>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v5M12 7.5h.01" />
  </Svg>
);
export const IconLink = (p: P) => (
  <Svg class={p.class}>
    <path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" />
  </Svg>
);

/** The bridgerr mark: an arch spanning two piers. */
export const Mark = (p: P) => (
  <svg viewBox="0 0 32 32" aria-hidden="true" class={p.class}>
    <path
      d="M3 23h26M6 23v-3.5C6 13.7 10.5 9 16 9s10 4.7 10 10.5V23"
      fill="none"
      stroke="currentColor"
      stroke-width="2.6"
      stroke-linecap="round"
    />
    <path
      d="M11 23v-4M16 23v-5.5M21 23v-4"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      opacity="0.55"
    />
  </svg>
);
