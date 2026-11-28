# 3.1.7 — 3D visual layer (UI only)
- Added to index.html and NEXUS-SINGLE-FILE/index.html: canvas 3D background (wireframe globe with orbiting satellite, parallax particle network, perspective grid floor), aurora lighting, cursor spotlight, glass panels with pointer-driven 3D tilt and animated gradient borders, 3D sidebar/buttons, staggered page-change reveal.
- Decorative only: draws no data and does not touch the API. "✦ 3D FX" button in the header turns it off (saved in localStorage). prefers-reduced-motion renders a static frame.
- Original file kept as index-before-3d.html. Backend, tests and extension unchanged.
