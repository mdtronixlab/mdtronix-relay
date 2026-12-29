# Release patch

The live server is older than `main`. `live-plus-family.patch` is what the release of 2026-12-28 adds to it, together with `src/family.ts` and migration 0011 from this branch. It can go once the live server is deployed from `main` again.


`live-plus-alerts.patch` goes on top of that, with `src/push.ts` and `tests/push.test.mjs` from this branch: alerts to the Smart Nivas app. It has no migration, and no new secret: it sends with the Google Home key, which needs the role "Firebase Cloud Messaging API Admin" in the Firebase project `mdtronix-cloud` (the project of that key; `smart-nivas` refuses accounts from outside the organization).

It also holds the fix for a home that went silent and stayed unreachable after it reconnected (`src/tunnel-do.ts`).
