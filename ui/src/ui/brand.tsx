// The T1 mark: a whale crossing a rounded gate, i.e. a request checked at
// the gate before it passes (docs/08 section 7). The cyan and orange copies
// slip apart behind the whale to give depth. Drawn for 40px and up; the tab
// icon (src/favicon.svg) is the flat small-size drawing. Colours come from
// styles.css; the CSP forbids inline style attributes.
const gate =
  "M16 2H48A14 14 0 0 1 62 16V48A14 14 0 0 1 48 62H16A14 14 0 0 1 2 48V16A14 14 0 0 1 16 2Z";
const whale =
  "M49.97 14.03C54.21 18.27 53.08 23.93 47.99 29.02C46.58 30.43 44.99 31.68 43.63 32.58C44.88 36.66 44.6 42.03 41.37 46.73C39.05 43.61 37.98 39.94 38.26 36.26C33.28 39.2 28.64 40.79 25.08 42.31C29.04 45.14 31.02 51.08 28.36 57.47C23.95 54.76 19.42 49.67 19.71 44.29C14.33 44.58 9.24 40.05 6.53 35.64C12.92 32.98 18.86 34.96 21.69 38.92C23.21 35.36 24.8 30.72 27.74 25.74C24.06 26.02 20.39 24.95 17.27 22.63C21.97 19.4 27.34 19.12 31.42 20.37C32.32 19.01 33.57 17.42 34.98 16.01C40.07 10.92 45.73 9.79 49.97 14.03Z";

export function Logo({ size = 40, label }: { size?: number; label?: string }) {
  return (
    <svg
      className="logo"
      width={size}
      height={size}
      viewBox="2 2 60 60"
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      <path className="logo-gate" d={gate} />
      <path className="logo-pass" d={whale} transform="translate(-1.6 -1.6)" />
      <path className="logo-block" d={whale} transform="translate(1.6 1.6)" />
      <path className="logo-whale" d={whale} />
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
