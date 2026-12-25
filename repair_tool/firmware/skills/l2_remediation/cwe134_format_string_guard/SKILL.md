---
skill_id: cwe134_format_string_guard
layer: L2_remediation
title: Untrusted Format String Token Guard
applicable_cwes:
  - CWE-134
root_cause_pattern: untrusted_carrier_used_as_format_argument
checked_c_invariant:
  pointer_model: "_Nt_array_ptr<char> fmt : literal_only_no_specifiers"
  safety_predicate: "'%' not in fmt && len(fmt) <= cap - 1"
  blame_boundary: "quarantine_format_specifiers_at_sink_entry"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: sink_local
allowed_primitives:
  - charset_guard
  - allowlist_charset_guard
  - bounds_guard
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Block '%' format directives before untrusted text enters printf-family sinks and preserve plain literal messages."
---
# L2 Remediation Playbook: Format String Guard

- Confirm whether the untrusted pointer occupies the format-string argument position before applying `charset_guard`.
- Block `%` specifiers (`%n`, `%s`, `%x`, `%p`) while preserving safe literal text.
