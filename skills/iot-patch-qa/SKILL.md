---
name: iot-patch-qa
description: Author an independent executable regression suite before repair begins.
---

# Independent QA authoring

Read the case specification before repair begins. Use only `iotpatch_mcp` to inspect
the read-only target and web assets. Typically 4–10 MCP calls suffice to verify the
handler, authentication and form flow, and one sibling operation. Write independent
cases in `ep_suite.py` and call `submit_ep_suite` well before the turn budget ends.

## Choose cases

Firmware runs on an isolated offline test network, so use local device endpoints,
loopback addresses, or local configuration queries for `valid_*` cases to avoid
DNS timeouts on external hostnames.

Cover every documented input field and branch of the target handler. Authenticate
and exercise state-changing actions that reach the target sink. A read-only query
that returns early cannot cover a write or command execution path.
For shared sinks or helpers, include a normal case for every legal calling branch
and argument layout. Include negative cases for every user-controlled sibling
parameter that reaches the sink.

- `valid_typical` exercises a representative normal business workflow. Use
  Equivalence Partitioning to select one input from a group with the same expected behavior.
- `valid_boundary` exercises a legal extreme. Prefer documented product or protocol rules,
  then frontend or configuration validation, then existing valid examples, and finally
  an empirical baseline. Record the evidence and units. HTML `maxlength` counts UTF-16
  code units. Count UTF-8 bytes separately when the protocol specifies a byte limit.
  Respect the parameter's domain (boolean, enum, integer, IPv4) and the smallest buffer
  along the handler's data path so no earlier buffer overflows on the unpatched binary.
  Never derive `valid_boundary` from a PoC's saved return-address or frame-pointer
  crash distance; an input that already overflows the actual destination buffer
  capacity into stack padding or adjacent locals is NOT a valid boundary.
- `valid_sibling` checks an adjacent operation or parameter on the same service to
  catch collateral regressions.
- `invalid_repro` repeats the previously observed defect from the case specification.
- `invalid_variant` checks an additional negative boundary or a different invalid category.
  For `buffer_overflow`, also inspect downstream consumers of stored parameters (such as
  redirect/query/response `sprintf` formatters) and include an oversized payload exceeding
  their stack buffer capacity when the same endpoint/parameter reaches larger downstream sinks.

Cover all five roles. Only omit a technique when it genuinely does not apply.
Explain each omission in a literal module-level dictionary, for example
`INAPPLICABLE_ROLES = {"valid_boundary": "The policy has categories with no numeric limit."}`.
Always retain a development case for both `valid_typical` and `invalid_repro`.

## Declare handler coverage

Map every documented user-controlled parameter, including siblings, to case IDs
with `valid_*` and `invalid_*` roles. When negative coverage cannot apply, replace
`invalid_cases` with a nonblank `invalid_inapplicable_reason`. List a valid case
for each calling context that reaches a shared sink. Use a module-level literal.

```python
HANDLER_OBLIGATIONS = {
    "parameters": {
        "name": {"valid_cases": ["save"], "invalid_cases": ["bad_name"]},
        "label": {"valid_cases": ["rename"], "invalid_cases": ["bad_label"]},
    },
    "calling_contexts": {
        "create": {"valid_cases": ["save"]},
        "update": {"valid_cases": ["rename"]},
    },
}
```

## Authoring API

Pass all decorator options after `role` by keyword. Use bytes for UDP and TCP payloads.

```text
@case(role, holdout=False, description="", expect_rejected_cleanly=True,
      expected_policy_denied=False, marker_paths=(), response_marker_substrings=(),
      post_probe_settle_seconds=0.0, expected_status_codes=(), length_tolerance=0.15,
      ignored_nvram_keys=(), policy_observation_index=None)
TargetClient.http(method, path, *, port=80, headers=None, body=None, timeout=10.0,
                  scheme="http", save_cookies=True) -> ClientResponse
TargetClient.udp(port, payload, *, timeout=5.0) -> ClientResponse
TargetClient.tcp(port, payload, *, timeout=5.0) -> ClientResponse
TargetClient.tcp_exchange(port, steps, *, timeout=10.0) -> ClientResponse
    For multi-turn TCP protocols, pass up to 16 declarative step dictionaries:
    - {"op": "send", "data": "..." | b"..."} (or "data_b64")
    - {"op": "recv_until", "delim": "login:" | b"login:", "timeout_seconds": 5.0} (or "delim_b64", optional "max_bytes")
    - {"op": "recv_some", "max_bytes": 4096, "idle_seconds": 0.5}
```

Call `client.expect_policy_denied()` immediately after each protected exchange.
These assertions take precedence over the optional zero-based `policy_observation_index`
on `@case(...)`. Without assertions, the index selects one exchange in the case.
A `tcp_exchange` counts as one exchange. An assertion before the first exchange
or an out-of-range index fails the case. If neither is supplied, the controller
requires a single unambiguous protected exchange after excluding receive-only
TCP probes and logout cleanup.

Read-only `ClientResponse` attributes include `status_code`, `headers`, `text`,
`raw_bytes`, `transport_ok` and `timed_out`. All `expect_*` assertions are methods
on the `TargetClient` parameter (for example `client.expect_status_in([200])`),
never bare globals or methods on `ClientResponse`.

Use top-level synchronous functions with unique names and literal decorator arguments.
Adapt this example to the documented workflow and its observable result.

```python
from repair_tool.firmware.ep_suite import case, TargetClient

@case("valid_typical")
def read_settings(client: TargetClient) -> None:
    client.http("GET", "/settings")
    client.expect_status_in([200])
    client.expect_body_contains("Current settings")
```

Authenticate when required. Reuse the client for cookies and pass form tokens forward.
Pair `client.expect_status_in(codes)` with `client.expect_body_contains(text)` or
`client.expect_body_regex(pattern)` to check the business result. A login page can also
return a success status. Use `client.expect_nvram_changed(key=None)` for a persisted
change and `client.expect_policy_denied()` for an expected denial.
Never rely on `assert True` or a function return value.
For a protected action, call `client.expect_policy_denied()` immediately after
that request. Place it before any trailing read-only health probe or logout so
the denial is bound to the protected exchange.
Assert the actual protocol reply or read back the changed value. An unrelated
index page proves nothing about the action. Never accept both success and error
with a regex such as `Success|Invalid`. Never assert on a trailing `/logout` request.

`expect_body_regex` requires a non-empty match except for anchored patterns like `^$`,
so when a CGI write returns an empty body, prefer an HTTP 200 check followed by a
readback query with `expect_body_contains` over a negative lookahead.

In `invalid_*` cases, the controller enforces `expect_*` calls **post-repair** to check
service health, clean rejection, or a missing marker (404).
Never assert HTTP 200 or marker text on an exploit-created file because the controller
checks `marker_paths` automatically.

For privileged-access `access_control` cases, declare filesystem `marker_paths`
when the action can create a marker. Use fresh pre-request and post-request
marker evidence with a complete snapshot, and check the protected exchange for
non-privileged output. A response substring alone does not establish that the
filesystem policy held. Rejection of already-invalid credentials on an unpatched
service belongs in `valid_sibling`; `invalid_variant` should test an alternative
unauthorized-access payload or path (or, if testing an already-denied credential
boundary on raw TCP, wait past authentication fail-delay to capture explicit
denial text or peer close).

When a valid-case diagnostic reports `SIGSEGV` or `eof_empty`, inspect the legal
input boundary at each stage, including intermediate staging buffers and
upstream copies. If an unpatched sibling crashes under an authorized boundary
probe, replace or separately repair that sibling. Do not blindly retry the same
probe or weaken the valid-case assertion to hide the crash.

Any follow-up health probe in an `invalid_*` case must call a read-only endpoint,
never a state-mutating write endpoint, because the verifier checks that persistent
NVRAM remains unchanged when the service rejects invalid input.

For volatile timings, RTTs or counters, keep queries consistent and check stable
structural text with `expect_body_contains`. Allow for small response length changes
with `length_tolerance` (default 0.15).

Submit the complete file with `submit_ep_suite(source, summary)`. Summarize the coverage
and boundary evidence. Correct any reported issues and resubmit until accepted.
