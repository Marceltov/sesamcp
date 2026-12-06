// The login pages' look: the same stylesheet and icons as the Python service (conformance/test_style.py compares them). Cobalt on ink, light
// and dark follow the browser. No JavaScript, no web fonts and nothing loaded from elsewhere: the page sits in an OAuth flow and stands on
// its own. Icons from Lucide 0.515.0 (https://lucide.dev, ISC licence, (c) Lucide Contributors).
/** The stylesheet of the login pages. */
export const STYLE =
  ":root{--accent:#2348a8;--accent-hover:#1b2f73;--ink:#121a2b;--muted:#4a5570;--line:#c9d1e0;--hair:rgba(18,26,43,.1);--bg" +
  ":#edf1f8;--card:#fff;--field:#fff;--danger:#a3261b;--danger-bg:#fdf0ee;--focus:#1b2f73;--on-accent:#fff;--font:system-ui" +
  ',-apple-system,"Segoe UI",Roboto,sans-serif;--font-heading:"Iowan Old Style",Charter,Georgia,serif;--font-eyebrow:ui-mon' +
  "ospace,SFMono-Regular,Menlo,Consolas,monospace;--radius:14px;--radius-sm:8px;--logo-height:2.25rem;color-scheme:light da" +
  "rk}@media (prefers-color-scheme:dark){:root{--accent:#9db6ff;--accent-hover:#c7d5ff;--ink:#e3e7ef;--muted:#a7b0c4;--line" +
  ":#3a4560;--hair:rgba(227,231,239,.1);--bg:hsl(224 26% 9%);--card:hsl(224 24% 13%);--field:hsl(224 26% 10%);--danger:#ffb" +
  "4a8;--danger-bg:rgba(255,120,100,.1);--focus:#9db6ff;--on-accent:hsl(224 26% 9%)}}*{box-sizing:border-box}body{margin:0;" +
  "min-height:100vh;display:grid;place-items:center;padding:1.5rem 1rem;background:var(--bg);color:var(--ink);font:16px/1.5" +
  "5 var(--font)}.card{width:100%;max-width:26rem;background:var(--card);border:1px solid var(--hair);border-radius:var(--r" +
  "adius);padding:2rem 1.75rem;box-shadow:0 1px 2px rgba(18,26,43,.04),0 12px 32px -12px rgba(18,26,43,.18)}.eyebrow{margin" +
  ":0 0 .35rem;font:600 .72rem/1.2 var(--font-eyebrow);letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}h1{" +
  "margin:0 0 1rem;font:600 1.85rem/1.15 var(--font-heading);letter-spacing:-.01em;overflow-wrap:anywhere}h2{margin:0 0 .5r" +
  "em;font-size:1.1rem;line-height:1.35}p{margin:0 0 1rem}.consent{color:var(--muted)}.consent b{color:var(--ink);font-weig" +
  "ht:600}.host{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em;overflow-wrap:anywhere}.wa" +
  "rn{color:var(--ink);font-weight:600}.error{margin:0 0 1.25rem;padding:.7rem .9rem;border-radius:var(--radius-sm);border-" +
  "left:3px solid var(--danger);background:var(--danger-bg);color:var(--danger);font-weight:500}form{margin:1.5rem 0 0}.fie" +
  "ld{margin:0 0 1.5rem}details .field{margin-bottom:1rem}.icon{flex:none;width:1em;height:1em;vertical-align:-.125em}.head" +
  "{display:flex;gap:1rem;justify-content:space-between;align-items:center;flex-wrap:wrap;margin:0 0 .5rem}label{display:in" +
  "line-flex;gap:.45rem;align-items:center;font-weight:600;font-size:.94rem}label .icon{color:var(--accent)}.head a{display" +
  ":inline-flex;gap:.25rem;align-items:center;font-size:.88rem;font-weight:600;color:var(--accent);text-underline-offset:.1" +
  "5em}.hint,.path,.bullets{margin:0 0 .6rem;font-size:.88rem;color:var(--muted)}.path{display:flex;flex-wrap:wrap;gap:.3re" +
  "m;align-items:center}.path .icon{color:var(--muted)}.path span{color:var(--ink);font-weight:500}.bullets p{display:flex;" +
  "gap:.45rem;align-items:center;margin:0 0 .2rem}.bullets ul{margin:0;padding-left:2.4rem;color:var(--ink)}.bullets li{mar" +
  "gin:.1rem 0}.bullets li::marker{color:var(--accent)}input{display:block;width:100%;margin-top:.85rem;padding:.65rem .8re" +
  "m;font:inherit;font-weight:400;color:var(--ink);background:var(--field);border:1px solid var(--line);border-radius:var(-" +
  "-radius-sm)}input:focus-visible,button:focus-visible,summary:focus-visible{outline:2px solid var(--focus);outline-offset" +
  ":2px;border-color:var(--accent)}details{margin:0 0 1rem;border:1px solid var(--hair);border-radius:var(--radius-sm);padd" +
  "ing:.6rem .85rem}details[open]{padding-bottom:.1rem}summary{display:flex;gap:.6em;align-items:baseline;cursor:pointer;fo" +
  "nt-size:.92rem;font-weight:600;color:var(--muted);list-style:none}summary::-webkit-details-marker{display:none}summary::" +
  'before{content:"";flex:none;display:inline-block;width:.45em;height:.45em;margin-bottom:.12em;border:solid currentColor;' +
  "border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .15s}details[open] summary{margin-bottom:.85rem}d" +
  "etails[open] summary::before{transform:rotate(45deg)}button{display:flex;gap:.5rem;align-items:center;justify-content:ce" +
  "nter;width:100%;margin-top:.25rem;padding:.75rem 1rem;font:inherit;font-weight:600;line-height:1.2;color:var(--on-accent" +
  ");background:var(--accent);border:0;border-radius:var(--radius-sm);cursor:pointer}button:hover{background:var(--accent-h" +
  "over)}button.quiet{background:none;color:var(--accent);padding:.25rem 1rem}button.quiet:hover{background:none;color:var(--accent-hover)}.steps p{padding-left:.9rem;border-left:2px solid var(--hair)}.steps b{display:block;font-size:.8rem;letter-spacin" +
  "g:.06em;text-transform:uppercase;color:var(--muted)}.logo{display:block;height:var(--logo-height);max-width:100%;backgro" +
  "und:var(--ink)}img.logo{background:none}.brand{display:flex;gap:.75rem;align-items:center}.sr{position:absolute;width:1p" +
  "x;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}@media (prefers-reduced-motion:reduce){summary::befor" +
  "e{transition:none}}";

/** What a theme may set: the page's own CSS variables, nothing else. */
export const THEME_VARIABLES = [
  "accent",
  "accent-hover",
  "bg",
  "card",
  "danger",
  "danger-bg",
  "field",
  "focus",
  "font",
  "font-eyebrow",
  "font-heading",
  "hair",
  "ink",
  "line",
  "logo-height",
  "muted",
  "on-accent",
  "radius",
  "radius-sm",
];

const NODES = {
  key: '<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>',
  lock: '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  user: '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
  mail: '<path d="m22 7-8.991 5.727a2 2 0 0 1-2.009 0L2 7"/><rect x="2" y="4" width="20" height="16" rx="2"/>',
  "arrow-up-right": '<path d="M7 7h10v10"/><path d="M7 17 17 7"/>',
  "chevron-right": '<path d="m9 18 6-6-6-6"/>',
  "shield-check":
    '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  "mouse-pointer-click":
    '<path d="M14 4.1 12 6"/><path d="m5.1 8-2.9-.8"/><path d="m6 12-1.9 2"/><path d="M7.2 2.2 8 5.1"/><path d="M9.037 9.69a.498.498 0 0 1 .653-.653l11 4.5a.5.5 0 0 1-.074.949l-4.349 1.041a1 1 0 0 0-.74.739l-1.04 4.35a.5.5 0 0 1-.95.074z"/>',
  "log-in": '<path d="m10 17 5-5-5-5"/><path d="M15 12H3"/><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>',
} as const;

/** The names of the icons there are. */
export const ICONS = Object.keys(NODES) as (keyof typeof NODES)[];

/** An icon, as inline SVG that screen readers skip. */
export const icon = (name: keyof typeof NODES): string =>
  `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${NODES[name]}</svg>`;

/** The media type of a logo, by its file's extension. */
export const IMAGE_TYPES: Record<string, string> = {
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
};
