# Lucky World Casino — starter project

Private, English-language virtual-credit gaming portal. This starter intentionally has **no real-money deposits, cash withdrawals, cash prizes, or player-to-player transfers**.

## Included
- Cloudflare Worker + D1 database
- Closed account creation (no public sign-up)
- One bootstrapped Super Admin
- Super Admin can create multiple Admins
- Each Admin can create multiple Sub Admins
- Admin/Sub Admin account scope is limited to accounts they create directly; Sub Admins can create Players
- Players start with 10,000 virtual credits
- Staff can add/deduct virtual credits from player accounts
- Password hashing (PBKDF2), signed 8-hour sessions, role checks, and a credit ledger

## Setup (computer recommended)
1. Create a Cloudflare D1 database named `lucky-world-casino-db`.
2. Copy its database ID into `wrangler.jsonc`.
3. Run `npx wrangler d1 execute lucky-world-casino-db --remote --file=./schema.sql`
4. Set secrets:
   - `npx wrangler secret put JWT_SECRET` (use a long random secret)
   - `npx wrangler secret put BOOTSTRAP_KEY` (another long random secret)
5. Install Wrangler and deploy:
   - `npm install -D wrangler`
   - `npx wrangler deploy`
6. Open the deployed site once. Create the Super Admin by sending a POST request to `/api/bootstrap` with JSON:
   `{"bootstrapKey":"YOUR_BOOTSTRAP_KEY","username":"yourname","password":"a-unique-password-at-least-12-chars"}`
   Do this only once. Then sign in through the website.

## Important hardening before public launch
This is a starter, not a completed audited casino product. Add rate limiting / bot protection, stricter CORS, secure account recovery, admin action audit review, robust transactional balance updates and game-round logic, security testing, backups, and legal review. Rotate the bootstrap key after setup or remove it from Worker secrets once the Super Admin is created.

## Local files
- `public/index.html` — website
- `src/worker.js` — API and authorization
- `schema.sql` — D1 schema
- `wrangler.jsonc` — Cloudflare configuration
