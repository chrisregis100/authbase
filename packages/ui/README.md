# @authbase/ui

Shared UI primitives for `apps/web`: Shadcn-style components on Radix UI and Tailwind CSS, plus
design tokens. This package contains no business pages.

## Setup in `apps/web`

```css
@import 'tailwindcss';
@import '@authbase/ui/tokens.css';
@source '../../../packages/ui/src';
```

Peer dependencies: `react`, `react-dom`, `tailwindcss` v4.

## Exports

| Import                    | Content                                                                                                                                                     |
| :------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@authbase/ui`            | `cn`, buttons, inputs, labels, checkbox, form field, alert, error banner, card, dialog, confirm dialog, badge, tabs, table, list helpers, skeleton, spinner |
| `@authbase/ui/tokens.css` | Light/dark CSS variables mapped for Tailwind v4                                                                                                             |

Interactive leaves (`Button`, `Label`, `Checkbox`, `Dialog`, `Tabs`) are Client Components.
Presentational primitives and `buttonVariants` stay usable from React Server Components.

## Accessibility

Primitives follow WCAG 2.1 AA expectations from the AuthBase specification: visible
`focus-visible` rings, explicit labels, `role="alert"` for errors, and Radix focus trap plus
restore on dialogs.
