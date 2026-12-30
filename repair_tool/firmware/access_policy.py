"""Interpret immutable access evidence identically during collection and verification."""
from __future__ import annotations

from collections.abc import Sequence

from .ep_assertions import Expectation, admissible_denial_assertion, body_matches
from .runtime_observations import (
    HttpObservation, MarkerObservation, ProtocolObservation, ServiceLivenessObservation,
    http_denied, http_exchange_completed, raw_reply, validate_send_metadata,
)

_Observation = ProtocolObservation | HttpObservation


def service_alive(probe: ServiceLivenessObservation) -> bool:
    """Require independent service health and no unaccounted crash signals."""
    return (probe.available and probe.probe_healthy() and probe.process_alive is not False
            and (probe.process_required is not True or probe.process_alive is True)
            and probe.service_alive_after and not probe.serial_crash_signals)


def _http(obs: _Observation) -> HttpObservation:
    return obs if isinstance(obs, HttpObservation) else obs.to_http_observation()


def exchange_completed(observation: _Observation) -> bool:
    """Distinguish a completed exchange or observed TCP FIN from partial evidence."""
    obs = _http(observation)
    if obs.protocol.lower() in ("http", "https"):
        return http_exchange_completed(obs)
    if obs.timed_out or any(k.lower() == "x-handshake-status" and v.lower() != "complete"
                            for k, v in obs.headers.items()):
        return False
    if obs.peer_closed and obs.receive in ("eof", "eof_empty", "delimiter_not_found"):
        return validate_send_metadata(obs) is not None
    return obs.transport_ok and obs.receive in ("complete", "response")


def _denial_matches(item: Expectation, reply: str) -> bool:
    return admissible_denial_assertion(item) and body_matches(item, reply)


def access_denied(
    observation: _Observation, *, marker_backed: bool = False,
    assertions: Sequence[Expectation] = (),
) -> bool:
    """Require protocol denial, calibrated marker absence or an asserted raw reply."""
    obs = _http(observation)
    if not exchange_completed(obs):
        return False
    if obs.protocol.lower() in ("http", "https"):
        return obs.http_status < 500 and (marker_backed or http_denied(obs.http_status, obs.headers))
    reply = raw_reply(obs)
    if reply is None:
        return False
    if not marker_backed and (obs.unconsumed_tail_b64 or (
            not reply.strip() and not (obs.peer_closed and reply == ""))):
        return False
    return (marker_backed or bool(assertions)) and all(_denial_matches(item, reply) for item in assertions)


def filesystem_marker_evidence(
    before: MarkerObservation | None, after: MarkerObservation | None,
    required_paths: Sequence[str], *, transition: bool,
) -> bool:
    """Check complete coverage, clean starting state and the required final state."""
    if (not required_paths or any(path.startswith("response:") for path in required_paths)
            or before is None or after is None or before.any_present):
        return False
    if not all(m.available and m.complete and set(required_paths).issubset(m.markers)
               for m in (before, after)):
        return False
    if transition:
        return any(after.markers[path]["present"] for path in required_paths)
    return not after.any_present


def baseline_access(protected: Sequence[_Observation], *, marker_transition: bool,
                    assertions: Sequence[Sequence[Expectation]] = ()) -> bool:
    """Require protected success, excluding a raw reply that proves QA's denial."""
    for index, observation in enumerate(protected):
        obs = _http(observation)
        if not exchange_completed(obs):
            return False
        if obs.protocol.lower() in ("http", "https"):
            if not marker_transition and not 200 <= obs.http_status < 300:
                return False
        else:
            reply = raw_reply(obs)
            if reply is None or (not marker_transition and not reply.strip()):
                return False
            # Even partial denial evidence rules out a clear baseline success.
            if not marker_transition and assertions and any(_denial_matches(item, reply) for item in assertions[index]):
                return False
    return bool(protected)


def candidate_access(
    protected: Sequence[_Observation], *, marker_backed: bool, liveness: ServiceLivenessObservation,
    before: MarkerObservation | None, after: MarkerObservation | None, paths: Sequence[str],
    assertions: Sequence[Sequence[Expectation]] = (),
) -> tuple[bool, str]:
    """Require independent health and evidence for every protected request."""
    if not protected or not service_alive(liveness):
        return False, "Missing protected exchange or unhealthy service"
    if after is not None and (not after.available or not after.complete or after.any_present):
        return False, "Marker evidence missing, incomplete or present"
    if (marker_backed or paths) and not filesystem_marker_evidence(before, after, paths, transition=False):
        return False, "Missing clean filesystem marker evidence"
    for index, obs in enumerate(protected):
        if not access_denied(obs, marker_backed=marker_backed, assertions=assertions[index] if assertions else ()):
            return False, "Protected exchange lacked a complete denial"
    return True, "Every protected exchange was denied"
