---
skill_id: l3_klaus_symbolic_redteam
layer: L3_verification
title: KLAUS AWRP Red-Team and Differential Symbolic Verification
applicable_cwes:
  - CWE-ALL
root_cause_pattern: incomplete_or_unsafe_patch_regression
checked_c_invariant:
  pointer_model: "altered_write_read_pair(patch_site, downstream_reader)"
  safety_predicate: "vuln_unreachability == UNSAT && benign_equiv == UNSAT && fail_safe == UNSAT"
mandatory_tools:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
site_selection_policy: sink_local
allowed_primitives:
  - bounds_guard
  - bounded_copy
  - charset_guard
  - path_traversal_guard
  - auth_gate
  - const_return
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Attack the staged patch using AWRP boundaries, double-encoded bypasses, sibling endpoint carriers, and blocked-branch fallthrough stress before sealing."
---
# L3 Verification Playbook: KLAUS AWRP Red-Team

1. Run `verify_symbolic_diff` to prove bounds (`max_len + prefix + 1 <= cap`), mandatory token coverage, complete cutset, and fail-safe return behavior.
2. Craft targeted `adversarial_payloads` for `verify_klaus_guided_fuzz`:
   - Exact off-by-one lengths (`cap - prefix`, `cap - prefix + 1`).
   - Double URL-encoded or case-varied metacharacters / traversal sequences (`%252e%252e/`, `%3b`).
   - Co-occurring sibling parameters carrying long or injected values.
   - Inputs that force the patch skip-branch to verify downstream readers do not dereference NULL.
3. Run `verify_equivalence_matrix` to confirm normal boundary inputs are not over-blocked.
4. Only call `commit_final_verification` once all 3 obligations pass; otherwise return one compact counterexample.
