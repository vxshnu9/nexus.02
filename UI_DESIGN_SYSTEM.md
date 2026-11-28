# NEXUS 3.1 UI Design System

## Direction
A restrained enterprise security operations console. The visual identity uses graphite surfaces, mineral-green accents, muted copper risk states, compact technical labels and evidence-first layouts. It deliberately avoids arcade neon, glowing gradients, toy-like icons and decorative motion that could be mistaken for live telemetry.

## Visual tokens
- Base: graphite `#0b0f13`
- Panels: `#121a20` and `#17221f`
- Borders: steel `#2a3840`
- Primary accent: mineral green `#9ab9ad`
- Secondary accent: muted copper `#c89a68`
- Critical state: subdued red `#d77c78`
- Text: cool off-white `#e7ecef`
- Typography: native system sans-serif stack; compact uppercase metadata labels

## Interaction principles
- Status must reflect API responses, never decorative assumptions.
- Illustrative maps and charts are explicitly labeled as illustrative.
- URL analysis shows score, category, confidence, matched evidence and recommended action.
- User feedback is submitted to the backend and creates review proposals; it does not silently alter detection rules.
- Connection testing distinguishes server reachability from token authentication.
- Reduced-motion preferences are respected.

## Responsive behavior
Desktop uses a fixed navigation rail and flexible content column. Tablet collapses the rail into horizontal navigation. Mobile stacks metrics, panels and scanner evidence.

## Security presentation
NEXUS local heuristic scores are not malware probabilities. A score of zero means no configured local rule matched; it is not a guarantee of safety. The interface states this beside results.
