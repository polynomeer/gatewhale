// The F4-a mark: a whale breaking out of a rounded badge, i.e. a request
// checked at the gate before it passes (docs/08 section 7). Colours come
// from styles.css; the CSP forbids inline style attributes.
export function Logo({ size = 40, label }: { size?: number; label?: string }) {
  return (
    <svg
      className="logo"
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      <rect className="logo-badge" x="4" y="12" width="48" height="46" rx="12" />
      <g transform="translate(6 6) scale(.88)">
        <path
          className="logo-whale"
          d="M4 38C4 27 16 21 29 21C38 21 45 25 49 29L53 22C50 20 47 16 47 12C51 13 54 15 56 18C57 14 60 11 63 11C62 16 59 20 56 23C55 30 52 35 47 38C42 46 33 51 22 51H17C9 51 4 46 4 38Z"
        />
        <circle className="logo-cut" cx="14" cy="33" r="2.3" />
        <path className="logo-groove" d="M6 42c7 2 16 2.5 25 .5M12 46.5c5 1.4 11 1.6 17 .4" />
      </g>
    </svg>
  );
}

export type IconName = "overview" | "sites" | "policies" | "events" | "deployments" | "nodes" | "audit";

const paths: Record<IconName, string> = {
  overview: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  sites: "M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17zM3.5 12h17M12 3.5c3 3 3 14 0 17M12 3.5c-3 3-3 14 0 17",
  policies: "M5 6h14M5 12h14M5 18h14M9 4v4M15 10v4M8 16v4",
  events: "M12 8v5M12 16.5h.01M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  deployments: "M12 19V5M6 11l6-6 6 6",
  nodes: "M5.5 4h13a1.5 1.5 0 0 1 1.5 1.5v3a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 8.5v-3A1.5 1.5 0 0 1 5.5 4zM5.5 14h13a1.5 1.5 0 0 1 1.5 1.5v3a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 18.5v-3A1.5 1.5 0 0 1 5.5 14z",
  audit: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
};

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}
