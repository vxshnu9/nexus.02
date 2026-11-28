# 3.2.0 — Aegis Core 3D layer (UI only)
- New real-time software-3D "Aegis Core" replaces the CSS cube in the Command Center hero: 80 glass plates with Lambert lighting, Fresnel rim glow, specular highlights, depth-sorted rendering, an inner pulsing energy core, three tilted orbital rings with CODE / URL / NET nodes, and a ground glow.
- Interaction: drag to spin with inertia; hover "opens" the plates; click sends a shockwave pulse. Colours follow the active theme.
- Cards (.metric/.card/.panel/.tile) get 3D tilt with a moving specular glare on hover (fine pointers only).
- Pauses when off-screen or tab hidden; static when prefers-reduced-motion; "✦ 3D FX" off hides it.
- Purely decorative: no data is generated. Backend, tests and extension are unchanged.
- Previous UI kept as index-before-aegis.html.
