---
skill_id: cwe22_path_traversal_guard
layer: L2_remediation
title: Filesystem Path Traversal Boundary Guard
applicable_cwes:
  - CWE-22
  - CWE-23
root_cause_pattern: unvalidated_relative_traversal_in_filesystem_path
checked_c_invariant:
  pointer_model: "_Nt_array_ptr<char> path : canonical_within_root"
  safety_predicate: "'..' not in path && '%2e' not in lower(path)"
  blame_boundary: "reject_before_file_open_or_stat"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: dominator_or_full_cutset
allowed_primitives:
  - path_traversal_guard
  - const_return
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Reject raw and encoded parent-directory traversal tokens prior to file access while allowing normal asset paths and extensions."
---
# L2 Remediation Playbook: Path Traversal Guard

- Block `../`, `..\`, `%2e%2e`, and double-encoded traversal forms before filesystem APIs.
- Verify normal static file paths continue serving expected status and content.
