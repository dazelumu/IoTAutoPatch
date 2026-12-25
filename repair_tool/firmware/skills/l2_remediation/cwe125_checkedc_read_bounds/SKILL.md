---
skill_id: cwe125_checkedc_read_bounds
layer: L2_remediation
title: Checked-C Spatial Read Bounds Clamp
applicable_cwes:
  - CWE-125
  - CWE-129
root_cause_pattern: unchecked_array_index_or_read_length
checked_c_invariant:
  pointer_model: "_Array_ptr<uint8_t> src : count(len)"
  safety_predicate: "0 <= index && index + read_bytes <= len"
  blame_boundary: "clamp_index_before_unchecked_deref"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: dominator_or_full_cutset
allowed_primitives:
  - bounds_guard
  - const_return
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Clamp untrusted index or read length strictly within the source object bounds before dereference. Verify blocked return values do not crash callers."
---
# L2 Remediation Playbook: Checked-C Spatial Read Bounds

- Verify the backing buffer size before guarding index or length arguments.
- Ensure blocked return values respect caller NULL/error handling contracts.
