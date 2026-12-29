# Release patch

The live server is older than `main`. `live-plus-family.patch` is what the release of 2026-12-28 adds to it, together with `src/family.ts` and migration 0011 from this branch. It can go once the live server is deployed from `main` again.


`live-plus-alerts.patch` goes on top of that, with `src/push.ts` and `tests/push.test.mjs` from this branch: alerts to the Smart Nivas app. It has no migration, and needs the secret `FCM_SERVICE_ACCOUNT`; without it `/v1/push` answers 503 and everything else works as before.
