---
skill_id: cwe787_checkedc_spatial_bounds
layer: L2_remediation
title: Checked-C Spatial Write Bounds Guard
applicable_cwes:
  - CWE-119
  - CWE-120
  - CWE-121
  - CWE-787
root_cause_pattern: unbounded_copy_or_format_into_fixed_region
checked_c_invariant:
  pointer_model: "_Nt_array_ptr<char> dst : byte_count(cap)"
  safety_predicate: "prefix_bytes + write_bytes + 1 <= cap && dst[total] == '\\0'"
  blame_boundary: "trap_or_clamp_at_unchecked_to_checked_entry"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: dominator_or_full_cutset
allowed_primitives:
  - bounds_guard
  - bounded_copy
  - bounded_append
  - formatted_bounds_guard
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Recover exact destination stack/heap capacity and format prefix bytes first. Enforce max_len <= cap - prefix - 1 with NUL termination. Never patch only the first crashing sink when sibling sinks share the same endpoint carrier."
---
# L2 Remediation Playbook: Checked-C Spatial Write Bounds

- Apply `bounded_copy` or `bounds_guard` with `max_len <= cap - format_prefix_bytes - 1`.
- Prefer a `common_dominator` guard when one upstream lookup strictly dominates all tainted sinks with a shared safe minimum bound and preserves valid behavior.
- Otherwise emit a complete `multi_sink_cutset` transaction covering every confirmed/derived sink with per-sink capacities.
- Never replace a live pointer-returning call with an unconditional `const_return` zero.
