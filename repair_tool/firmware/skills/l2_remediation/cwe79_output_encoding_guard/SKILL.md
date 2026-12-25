---
skill_id: cwe79_output_encoding_guard
layer: L2_remediation
title: Output Reflection Metacharacter Guard
applicable_cwes:
  - CWE-79
root_cause_pattern: unencoded_carrier_reflected_in_http_response
checked_c_invariant:
  pointer_model: "_Nt_array_ptr<char> out : safe_markup_text"
  safety_predicate: "for_all c in out: c not in <>\\\"'"
  blame_boundary: "reject_or_sanitize_before_response_sink"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: sink_local
allowed_primitives:
  - charset_guard
  - allowlist_charset_guard
  - const_return
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Intercept markup/script delimiters before they enter response writers or header builders while preserving normal alphanumeric configuration values."
---
# L2 Remediation Playbook: Output Reflection Guard

- Cover raw and URL-encoded `<`, `>`, `"`, `'` delimiters when downstream writers decode query/form values.
- Keep guard sink-local so unrelated HTTP responses remain intact.
