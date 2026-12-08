"""Application-controlled acquisition and scoped retention of validated evidence."""

from __future__ import annotations

from copy import deepcopy
import ipaddress
import uuid

from core.correlation import CorrelationInput, ParserMetadata, _canonical_ip
from core.detection import detect_authentication_incidents
from core.models import DetectionConfig, DetectionResult
from intelligence.models import IntelligenceLookup
from intelligence.validation import InvalidPublicIP, validate_public_ip
from servers import log_server

from client.models import AuthoritativeEvidence, InvestigationHandle


class EvidenceError(ValueError):
    """Sanitized failure involving application-owned investigation state."""


def canonical_ip(value: str) -> str:
    """Canonicalize an IP without DNS or external requests."""
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        raise EvidenceError("invalid source IP") from None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped if mapped is not None else address)


def _new_id() -> str:
    """Create an application-owned investigation identifier."""
    return uuid.uuid4().hex


class EvidenceStore:
    """Bounded in-memory store whose callers receive deep-copy snapshots."""

    def __init__(self) -> None:
        self._states: dict[str, AuthoritativeEvidence] = {}

    def create_fixture(
        self, fixture_name: str, threshold: int, window_minutes: int
    ) -> InvestigationHandle:
        """Acquire one approved fixture through existing bounded server/core code."""
        if type(threshold) is not int or type(window_minutes) is not int:
            raise EvidenceError("invalid detection configuration")
        try:
            log_server._validate_fixture_name(fixture_name)
            configuration = DetectionConfig(
                failure_threshold=threshold, window_minutes=window_minutes
            )
            parsed = log_server._load_fixture(fixture_name)
        except Exception:
            raise EvidenceError("approved fixture could not be acquired") from None
        investigation_id = _new_id()
        detection = detect_authentication_incidents(parsed, configuration)
        state = AuthoritativeEvidence(
            investigation_id=investigation_id,
            fixture_name=fixture_name,
            detection=detection,
            parser=ParserMetadata.from_parsing_result(parsed),
        )
        self._states[investigation_id] = deepcopy(state)
        return InvestigationHandle(
            investigation_id=investigation_id,
            fixture_name=fixture_name,
            detection_configuration=configuration,
        )

    def create_public_ip(self, ip_address: str) -> InvestigationHandle:
        """Create an explicitly scoped standalone public-IP investigation."""
        try:
            canonical = validate_public_ip(ip_address)
        except InvalidPublicIP:
            raise EvidenceError("standalone IP is not an eligible public address") from None
        configuration = DetectionConfig()
        investigation_id = _new_id()
        empty_detection = DetectionResult(
            findings=[],
            configuration=configuration,
            source_event_count=0,
            unique_event_count=0,
        )
        self._states[investigation_id] = AuthoritativeEvidence(
            investigation_id=investigation_id,
            source_ip=canonical,
            detection=empty_detection,
            parser=None,
        )
        return InvestigationHandle(
            investigation_id=investigation_id,
            source_ip=canonical,
            detection_configuration=configuration,
        )

    def get(self, investigation_id: str) -> AuthoritativeEvidence:
        """Return a deep copy so caller mutation cannot alter retained state."""
        state = self._states.get(investigation_id)
        if state is None:
            raise EvidenceError("unknown investigation")
        return deepcopy(state)

    def discard(self, investigation_id: str) -> None:
        """Discard one investigation and all retained normalized evidence."""
        self._states.pop(investigation_id, None)

    def add_intelligence(self, investigation_id: str, lookup: IntelligenceLookup) -> None:
        """Retain one validated normalized lookup for its exact investigation/IP."""
        state = self.get(investigation_id)
        if lookup.canonical_ip is None:
            raise EvidenceError("intelligence result lacks a canonical IP")
        canonical = canonical_ip(lookup.canonical_ip)
        if canonical not in self.allowed_ips(investigation_id):
            raise EvidenceError("intelligence IP is not authorized for this investigation")
        if canonical_ip(lookup.requested_ip) != canonical:
            raise EvidenceError("intelligence IP does not match its request")
        for provider in lookup.providers:
            if provider.ip_address is not None and canonical_ip(provider.ip_address) != canonical:
                raise EvidenceError("provider IP does not match its investigation")
        if any(
            item.canonical_ip is not None and canonical_ip(item.canonical_ip) == canonical
            for item in state.intelligence_results
        ):
            raise EvidenceError("intelligence IP was already enriched")
        state.intelligence_requested = True
        state.intelligence_results.append(deepcopy(lookup))
        self._states[investigation_id] = state

    def mark_intelligence_requested(self, investigation_id: str) -> None:
        """Record an attempted authorized enrichment without adding fabricated data."""
        state = self.get(investigation_id)
        state.intelligence_requested = True
        self._states[investigation_id] = state

    def allowed_ips(self, investigation_id: str) -> set[str]:
        """Return only source IPs observed in local findings or explicit scope."""
        state = self.get(investigation_id)
        values = set()
        if state.source_ip:
            values.add(canonical_ip(state.source_ip))
        for finding in state.detection.findings:
            values.add(_canonical_ip(finding.source_ip))
        return values

    def known_event_ids(self, investigation_id: str) -> set[str]:
        """Return bounded supporting identifiers from the retained detection."""
        state = self.get(investigation_id)
        identifiers: set[str] = set()
        for finding in state.detection.findings:
            identifiers.update(finding.supporting_event_ids)
            if finding.successful_event_id:
                identifiers.add(finding.successful_event_id)
        return identifiers

    def correlation_input(self, investigation_id: str) -> CorrelationInput:
        """Construct a fresh privileged correlation model from retained state."""
        state = self.get(investigation_id)
        return CorrelationInput(
            investigation_id=state.investigation_id,
            detection=deepcopy(state.detection),
            parser=deepcopy(state.parser),
            intelligence_requested=state.intelligence_requested,
            intelligence_results=deepcopy(state.intelligence_results),
        )

    def validate_source_ip(self, investigation_id: str, source_ip: str) -> str:
        """Require a requested source IP to belong to the active investigation."""
        canonical = canonical_ip(source_ip)
        if canonical not in self.allowed_ips(investigation_id):
            raise EvidenceError("source IP is not authorized for this investigation")
        return canonical
