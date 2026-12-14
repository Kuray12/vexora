# 05 — UI/UX Design System

The design target is a dense, calm, professional SOC console that reads like an
instrument, not a marketing page. Tokens live in
`apps/web/src/app/globals.css` and are exposed to Tailwind as semantic utility
names (`bg-surface`, `text-muted`, `border-border`, `text-sev-critical`, …).
Components must use these semantic tokens. Raw hex values in components are
not allowed.

## 1. Principles

1. **Colour carries meaning.** Blue = interactive/brand, red/orange/yellow/green = severity or health, violet = AI-generated content. Nothing is coloured for decoration.
2. **Borders, not shadows.** Surfaces are separated by 1 px borders and a small step in lightness. Shadows appear only on floating layers (menus, dialogs).
3. **Density with hierarchy.** 13–14 px body text, compact rows (36 px), and one clear page title per screen. No hero sections inside the app.
4. **Honest states.** Every data region has loading, empty, error and *unavailable* states. Unavailable means the capability does not exist yet; the screen names the phase that delivers it. Placeholder numbers are never shown.
5. **Monospace for machine values.** IPs, hashes, IDs, timestamps and permission codes use the mono font so they can be scanned and compared.

## 2. Colour tokens

| Token | Dark (default) | Light | Use |
|---|---|---|---|
| `--background` | `#070B14` | `#F4F6FA` | App canvas |
| `--surface` | `#0C1220` | `#FFFFFF` | Panels, cards, tables |
| `--surface-2` | `#111A2C` | `#EEF1F6` | Hover, table header, inputs |
| `--surface-3` | `#18233A` | `#E3E8F0` | Selected/active |
| `--border` | `#1C2740` | `#DCE2EB` | Default 1 px borders |
| `--border-strong` | `#2A3A57` | `#C3CCDA` | Inputs, focus-adjacent |
| `--foreground` | `#E6EBF4` | `#0B1424` | Primary text |
| `--muted` | `#94A1B8` | `#4A5870` | Secondary text |
| `--subtle` | `#66748C` | `#6F7C91` | Tertiary text, placeholders |
| `--primary` | `#2F86FF` | `#1660E8` | Primary actions, links, active nav |
| `--primary-foreground` | `#FFFFFF` | `#FFFFFF` | Text on primary |
| `--ring` | `#38BDF8` | `#1660E8` | Focus ring (brand cyan in dark) |
| `--sev-critical` | `#F04444` | `#C81E1E` | Critical / destructive |
| `--sev-high` | `#F7832B` | `#C2540A` | High |
| `--sev-medium` | `#E8B923` | `#A16207` | Medium / warning |
| `--sev-low` | `#2FC46B` | `#15803D` | Low / healthy |
| `--sev-info` | `#7C8BA5` | `#5B6B84` | Informational / unknown |
| `--ai` | `#A78BFA` | `#6D4AE0` | AI-generated content markers |

Brand gradient colours (`#1E6BFF → #22D3EE`) appear **only** inside the
supplied logo artwork and are not used for UI chrome.

## 3. Typography

| Role | Font | Size / line-height | Weight |
|---|---|---|---|
| Page title | Geist Sans | 20 / 28 | 600 |
| Section title | Geist Sans | 14 / 20 | 600 |
| Body | Geist Sans | 14 / 20 | 400 |
| Table / dense | Geist Sans | 13 / 18 | 400 |
| Meta / label | Geist Sans | 12 / 16 | 500 |
| Overline (nav groups) | Geist Sans | 11 / 16, tracking 0.06em, uppercase | 600 |
| Machine values | Geist Mono | 12–13 | 400 |
| KPI value | Geist Sans tabular-nums | 24 / 32 | 600 |

The fonts come from the `geist` npm package and are self-hosted at build
time, so offline / on-prem builds need no font CDN.

## 4. Spacing, radius, elevation

- 4 px base grid. Common steps: 4, 8, 12, 16, 24, 32.
- Page gutter 24 px on desktop, 16 px below 768 px.
- Radius: `sm` 4 px (badges, inputs), `md` 6 px (buttons, panels), `lg` 8 px (dialogs). No pill-shaped containers.
- Elevation: none for in-flow surfaces; `shadow-lg` + border for popovers and dialogs only.

## 5. Component inventory (Phase 1)

| Component | Location | Notes |
|---|---|---|
| Button | `components/ui/button.tsx` | `default`, `secondary`, `outline`, `ghost`, `destructive`; sizes `sm`/`md`/`icon`. Loading state disables and shows a spinner. |
| Input, Label, Checkbox, Select, Switch, Textarea | `components/ui/*` | 36 px height, `surface-2` fill. |
| Dialog, Sheet, DropdownMenu, Popover, Tooltip | Radix-based (shadcn/ui) | Focus-trapped, keyboard-accessible. |
| Table | `components/ui/table.tsx` | Sticky header, 36 px rows, mono for IDs. On mobile, feature tables switch to a stacked list (`ResponsiveList`). |
| Badge | `components/ui/badge.tsx` | `severity`, `status`, `ai`, `planned` variants. |
| Panel | `components/ui/panel.tsx` | Bordered surface with header (title, description, actions). |
| StatTile | `components/ui/stat-tile.tsx` | Renders a value **or** an explicit state (`unavailable`, `empty`, `error`). It has no prop for invented trends. |
| EmptyState / UnavailableState | `components/ui/states.tsx` | Unavailable state shows the phase and the missing prerequisite. |
| PageHeader | `components/layout/page-header.tsx` | Breadcrumbs + title + description + actions. |

## 6. Layout

```
┌──────────┬──────────────────────────────────────────────────────┐
│ Logo     │ Breadcrumbs            [⌘K Search] [🔔] [Theme] [User] │
│──────────│──────────────────────────────────────────────────────│
│ OVERVIEW │  Page title                              [Actions]    │
│ Dashboard│  Description                                          │
│ SOC OPS  │ ┌───────────────────────────────────────────────────┐ │
│ Alerts ⓟ │ │ Workspace                                         │ │
│ …        │ │                                                   │ │
│ ADMIN    │ └───────────────────────────────────────────────────┘ │
│ Users    │                                                       │
│ «        │                                                       │
└──────────┴──────────────────────────────────────────────────────┘
ⓟ = "Planned" marker for capabilities not yet implemented
```

- Sidebar: 248 px expanded and 56 px collapsed (icon-only with tooltips). The
  state persists per browser. Below 1024 px it becomes an off-canvas sheet.
- Navigation entries are filtered by the user's permissions. Entries for
  modules that are not built yet appear with a **Planned** badge. They open an
  *Unavailable* page that names the phase and its prerequisites.
- Global search (⌘K / Ctrl+K) in Phase 1 searches **the pages the user can
  access**, and its label says "Jump to page…". Security data search arrives
  with OpenSearch in Phase 2.
- The notification center opens a panel. In Phase 1 that panel states that
  alert notifications start with SIEM ingestion.

## 7. Login

Split layout. The left panel holds the supplied logo, the product name, the
tagline *Intelligence Without Boundaries*, and a factual description of the
platform's purpose. It contains no statistics and no testimonials. The right
panel holds the form. The MFA step and the forced password change step reuse
the same panel. *Forgot password?* explains the actual process (administrator
reset), because e-mail reset is not configured.

## 8. Logo usage

Source artwork is in `brand/source/` (raster only). `brand/extract_logo.py`
produces transparent crops of the existing variants (dark, light, monochrome,
mark, app icon, favicons) without altering the artwork. The UI uses the
dark-surface logo in dark mode and the light-surface logo in light mode.
Replace the outputs with vector masters when they become available.

> Note: the supplied brand board carries the tagline "Smarter security. Deeper
> insights." The product philosophy in the master prompt is "Intelligence
> Without Boundaries". The UI uses the latter in text only; it does not modify
> the board artwork. Brand owners should confirm the official tagline.

## 9. Accessibility

- Text contrast ≥ 4.5:1 against its surface in both themes; severity colours are always paired with a text label (never colour alone).
- Visible focus ring (`--ring`, 2 px) on every interactive element.
- All icon-only buttons have `aria-label`s; dialogs are labelled.
- Motion limited to 150 ms opacity/transform transitions, disabled under `prefers-reduced-motion`.
