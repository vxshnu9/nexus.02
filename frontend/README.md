# Frontend source status

The supported NEXUS runtime is the single-file `../index.html` served by the FastAPI application on port 8000. It is the version covered by the release tests and is the UI opened by `START_NEXUS.bat`.

This folder contains retained React/Vite development source from an earlier UI iteration. It is not the supported runtime entry point and may not contain every workspace or fix present in the single-file release. Do not use `npm run dev` for the normal NEXUS installation. Node.js is not required to install or run the supported release.
