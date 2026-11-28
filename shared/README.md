# Shared security contracts

The canonical backend URL analyzer and source scanner are in `backend/app/security.py`. The browser extension contains a deliberately small synchronous subset in `extension/content.js` so click warnings can happen before navigation without sending page contents to the API. Keep both rule sets aligned when extending detection. The backend result schema is the canonical persisted event format.
