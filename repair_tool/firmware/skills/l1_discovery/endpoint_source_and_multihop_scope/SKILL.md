---
skill_id: l1_endpoint_multihop_discovery
layer: L1_discovery
title: Endpoint Source Discovery and Multi-Hop Impact Tracing
applicable_cwes:
  - CWE-ALL
root_cause_pattern: unknown_or_multi_sink_endpoint_carrier
checked_c_invariant:
  pointer_model: "untrusted_endpoint_input -> custom_source -> multi_hop_sinks"
  safety_predicate: "all tainted reachable sinks enumerated before patching"
mandatory_tools:
  - analyze_cfg_and_paths
  - inspect_site_contract
site_selection_policy: dominator_or_full_cutset
allowed_primitives:
  - bounds_guard
  - bounded_copy
  - bounded_append
  - formatted_bounds_guard
  - charset_guard
  - allowlist_charset_guard
  - path_traversal_guard
  - auth_gate
  - const_return
forbid_const_return_on_live_value: true
required_verifiers:
  - verify_symbolic_diff
  - verify_klaus_guided_fuzz
  - verify_equivalence_matrix
guidance: "Trace custom sources, 1..3 callee hops, and runtime-confirmed sinks without relying on fixed vendor API names."
---
# L1 Discovery Playbook: Endpoint Source & Multi-Hop Scope

1. **Locate custom or stripped input getters**:
   - Use `find_xrefs_and_callgraph(text="<param>")` on request field names, URL delimiters, and nearby error strings.
   - Common vendor SDK input-wrapper naming clues include `websGetVar`, `nvram_get`, `nvram_safe_get`, `sobj_get_string`, `xmldbc_get`, `cgi_get_param`, and `lua_tolstring` — confirm semantics via disassembly before trusting them.
   - Call `decompile_function(address)` on referencing functions to identify custom source wrappers even when symbols are stripped.
2. **Trace multi-hop helper chains (`1..3` hops)**:
   - Follow internal helper callees that receive the untrusted return pointer or buffer argument.
   - Common vendor command/output wrappers include `doSystemCmd`, `twsystem`, `websWrite`, `sobj_add_string`, `xmldbc_set`.
   - Pass discovered helper addresses via `custom_sources` and `custom_sinks` when calling `analyze_cfg_and_paths`.
3. **Separate tainted sinks from innocent local calls**:
   - When multiple `sprintf`/`strcpy`/wrapper calls appear in one function, run `trace_runtime_sites(sites=[...])` with the trigger input to confirm which sites actually execute on the fault path.
4. **Commit attribution & inspect contracts**:
   - Finish discovery by calling `commit_root_cause_attribution(...)`, `load_expert_skill(...)`, and `inspect_site_contract(...)` for every sink in the cutset before calling `stage_candidate_patch`.
