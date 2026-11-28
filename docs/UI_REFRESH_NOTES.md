# NEXUS 3.0 — Command Centre UI Refresh

The self-hosted dashboard and `NEXUS-SINGLE-FILE/index.html` now use the supplied NEXUS 3.0 command-centre visual direction:

- Near-black navy base with electric blue, cyan, violet and green accents.
- Compact operations sidebar and command header.
- Four KPI cards across the top.
- Three-column command-centre composition with system status, recent activity, AI investigator, animated globe/shield, analytics, threat-map illustration, scan shortcuts and protection status.
- Responsive tablet/mobile layout and reduced-motion support.
- Existing API calls, authentication pairing, scan workflows, event history, reports and settings are retained.

Data integrity notes:
- KPI values are read from the connected backend; absent values show `—` rather than invented totals.
- The world-map visual is explicitly labelled illustrative, not live geolocation or live threat telemetry.
- Analytics line art is decorative; displayed totals remain backend-derived.
- API and extension states are based on actual connection/heartbeat values.

The visual reference image supplied for this redesign is included as `NEXUS-UI-REFERENCE.png`.
