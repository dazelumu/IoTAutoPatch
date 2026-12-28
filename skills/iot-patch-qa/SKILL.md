---
name: iot-patch-qa
description: Author an independent executable regression suite before repair begins.
---

# Independent QA authoring

Work in an isolated QA session before any code changes. Read the case specification,
the original target and static web assets. Treat the target and assets as read-only.
Use the available inspection tools to confirm operations, parameters and expected effects.
Write a compact Python file named `ep_suite.py`. Keep each case independent.

## Choose cases

- `valid_typical` exercises a representative normal business workflow. Use
  Equivalence Partitioning to select one input from a group with the same expected behavior.
- `valid_boundary` exercises a legal extreme. Prefer documented product or protocol rules,
  then frontend or configuration validation, then existing valid examples, and finally
  an empirical baseline. Record the evidence and units. HTML `maxlength` counts UTF-16
  code units. Count UTF-8 bytes separately when the protocol specifies a byte limit.
- `valid_sibling` checks an adjacent operation or parameter on the same service to
  catch collateral regressions.
- `invalid_repro` repeats the previously observed defect from the case specification.
- `invalid_variant` checks an additional negative boundary or a different invalid category.

Cover all five roles. Only omit a technique when it genuinely does not apply.
Explain each omission in a literal module-level dictionary, for example
`INAPPLICABLE_ROLES = {"valid_boundary": "The policy has categories with no numeric limit."}`.
Always retain a development case for both `valid_typical` and `invalid_repro`.

## Write executable cases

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

Use `http(method, path, headers=..., body=...)` for HTTP and `udp(port, payload)` or
`tcp(port, payload)` for byte messages. Authenticate when required. Reuse the client
across steps so it carries cookies automatically. Pass any required form token forward.
Check the final response for a specific business result with `expect_body_contains(text)`
or `expect_body_regex(pattern)`. A generic login page can also return a success status.
Use `expect_nvram_changed(key)` for a persisted change and `expect_policy_denied()` for
an expected denial. Never rely on `assert True` or a function return value.

Submit the complete file with `submit_ep_suite(source, summary)`. Summarize the coverage
and boundary evidence. Correct any reported issues and resubmit until accepted.
