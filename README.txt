Hapi Tash Cloudflare Worker + Durable Object deployment

Files:
- worker.js: complete supplied Hapi Tash Worker source
- wrangler.jsonc: Worker name, existing D1 binding, ROOM_HUB binding, and SQLite Durable Object export

IMPORTANT:
This package is intended to deploy to the existing Worker named hapi-tash-api.
Deploying with Wrangler updates that Worker. Review Cloudflare account and Worker target before deploying.

Requirements:
- Node.js installed
- Wrangler 4
- Access to the Cloudflare account that owns hapi-tash-api

Commands:
  npm install --save-dev wrangler
  npx wrangler login
  npx wrangler deploy

After successful deployment:
1. Open hapi-tash-api > Settings > Bindings.
2. Confirm D1 binding DB is still hapi-tash-db.
3. Confirm Durable Object binding ROOM_HUB points to RoomHub.
4. Confirm Cloudflare has provisioned the RoomHub SQLite namespace.

Do not create a second manual Durable Object binding in the dashboard after deployment.
The Flutter app still needs a WebSocket client for /rooms/live; this Worker deployment alone does not complete app-side live updates.
