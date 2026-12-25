---
skill_id: cwe78_command_injection_guard
layer: L2_remediation
title: Command Execution Metacharacter Quarantine
applicable_cwes:
  - CWE-78
  - CWE-77
root_cause_pattern: untrusted_carrier_interpolated_into_shell_command
checked_c_invariant:
  pointer_model: "_Nt_array_ptr<char> arg : safe_charset"
  safety_predicate: "for_all c in arg: c not in ;|`$><&\\n\\r'\\\"\\\\"
  blame_boundary: "reject_before_command_formatter_or_exec"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: dominator_or_full_cutset
allowed_primitives:
  - charset_guard
  - allowlist_charset_guard
  - const_return
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Prefer context-aware format validation (digits/IP/hostname) or block shell metacharacters (including encoded variants decoded downstream) across all reachable command sinks sharing the same endpoint parameter."
---
# L2 Remediation Playbook: Command Injection Quarantine

- Inspect both the formatter (`sprintf`) and the execution wrapper (`system`/`popen`/custom shell helper) via `decompile_function`.
- Reject `;`, `|`, `` ` ``, `$`, `>`, `<`, `&`, `\n`, `\r`, quotes, and backslashes before shell invocation.
- Preserve benign configuration values such as hostnames, IPs, numeric timers, and MAC addresses.
