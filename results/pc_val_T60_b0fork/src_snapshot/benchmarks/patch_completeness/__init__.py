"""Patch-completeness benchmark: PoV -> harness set -> incomplete-patch verdict.

Plan: docs/patch-completeness-plan-2026-10-30.md. Modules:

  items      the three-build items (V, P_inc, P_com) per split pair, with the
             chain-end / exclusion / tier rules of plan §1
  harness_sets  where each prior case's accepted harnesses live on disk
  modal_app  run the harness set (and the B0/B1 baselines) on P_inc and P_com
  score      verdicts, F1 at every fuzz budget, filter calibration
"""
