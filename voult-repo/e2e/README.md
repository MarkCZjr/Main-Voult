# End-to-end check of the website

Drives the real page in a headless DOM against a running API (sign-up, email confirmation, test funds, bank transfer, history, validation, security tab, log-out).

1. Start the API in test mode, logging to a file so the confirmation link can be read:

       cd backend
       DEMO_MODE=1 DATABASE_URL=postgresql://.../voult_test uvicorn main:app --port 8770 > /tmp/ui-server.log 2>&1

2. Run the check:

       cd e2e && npm install jsdom@24 && SERVER_LOG=/tmp/ui-server.log node e2e.js
