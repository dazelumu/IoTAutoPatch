---
skill_id: cwe287_auth_and_disclosure_gate
layer: L2_remediation
title: Authorization and Secret Disclosure Gate
applicable_cwes:
  - CWE-287
  - CWE-306
  - CWE-200
root_cause_pattern: missing_auth_check_or_sensitive_state_disclosure
checked_c_invariant:
  pointer_model: "_Checked auth_context ctx : privilege_verified"
  safety_predicate: "authorized(ctx) && !leaks_sensitive_token(response)"
  blame_boundary: "fail_closed_before_privileged_or_disclosure_branch"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: entry_gate
allowed_primitives:
  - auth_gate
  - const_return
  - charset_guard
forbid_const_return_on_live_value: false
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Cover every handler branch that exposes credentials or executes privileged actions. Use intra-firmware analogy to mirror native auth checks from sibling handlers."
---
# L2 Remediation Playbook: Auth & Disclosure Gate (Intra-Firmware Analogy)

1. Use `find_xrefs_and_callgraph` and `decompile_function` on sibling authenticated handlers in the same binary.
2. Mirror the firmware's native session/token check or fail-closed redaction gate before sensitive data is written.
3. Verify unauthenticated requests are blocked while authenticated control requests remain intact.
