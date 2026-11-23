# Branch `ml-only`: the model alone decides

On this branch the rules are **not run**. The trust level of every session is the prediction of
the current ML model from its 25 features, nothing else. It exists to see what the model does on
its own, next to `main` (rules + model).

## What changes

| | `main` | `ml-only` |
|---|---|---|
| Rules (root, Frida, emulator, attestation, history, network checks) | decide the level | not run |
| ML model | can raise the level (`ML_MODE=enforce`) or only be recorded (`shadow`) | **is** the level; `ML_MODE` is ignored |
| Model cannot score (no model, < 60% of features, error) | rules decide | level 3 (step up), reason `ML_UNSCORED` |
| Reasons | rule codes (`RT_FRIDA`, `AP_CERT_MISMATCH`, ...) | `ML_<HEAD>` for each threat head over its threshold, `ML_ANOMALY` from the 97th percentile, `ML_DRIVERS` (top features) |
| `rules_level` in the response and database | 1-5 | `null` |
| `ml_mode` | `enforce` / `shadow` | `ml_only` |

Still computed and stored as before: normalisation, key attestation and the payload signature
(`assurance`), the server-side signals (history, network, geo), the risk score (inside the level's
band, positioned by the model), the label and the outcome per action.

The schema change is one line: `session_results.rules_level` may be NULL. Sessions from this branch
have no rules level, so `train_shadow.py` never uses them as "low-risk" training rows.

## What it means with today's model

The model is trained on synthetic data. On the 52 real sessions collected so far
(17-20 Nov 2026), deciding by the model alone gives:

| | rules + model (now) | model only |
|---|---|---|
| Level 1 | 16 | 50 |
| Level 2 | 15 | 1 |
| Level 3 | 19 | 1 (could not score) |
| Level 4 | 2 | 0 |

- The two level-4 sessions (a debug build: wrong signing certificate) become level 1. The model has
  no feature for the signing certificate, attestation or history.
- Developer options / ADB no longer step anyone up (18 sessions 3 -> 1); reinstalls no longer count.
- In the tests (small test model), a rooted phone with Frida is level 4 instead of 5 (only one
  threat head fires), and inline hooks in native code are not detected at all (no model feature).

So this branch is for measuring the model, not for protecting users: until the model is retrained
on real devices and attack sessions, a failed attestation or a repackaged app is allowed through.
