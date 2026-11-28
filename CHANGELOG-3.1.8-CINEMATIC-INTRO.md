# 3.1.8 — Cinematic scroll intro (UI only)
- New full-screen, scroll-driven intro in index.html and NEXUS-SINGLE-FILE/index.html, modelled on the supplied reference video: stone portal -> vortex -> terrain fly-over -> light ribbons -> HUD-framed bloom -> fire streak and "Enter NEXUS" button.
- Procedural canvas only: no video, images or network assets, so it works offline.
- Controls: scroll or use the side dots, "Skip intro" or Esc to leave, "◐ Intro" header button to replay. Shown once per browser tab session; add ?skip to the URL to bypass.
- Visuals are illustrative and show no live data. prefers-reduced-motion is respected.
- Backend, tests and extension unchanged. Previous UI saved as index-before-3d.html.
