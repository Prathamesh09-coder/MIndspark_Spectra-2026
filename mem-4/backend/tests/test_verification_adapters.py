from app.services.verification_adapters import (
    FixPilotPatchProvider,
    OwaspResultProvider,
    SecurityStateProvider,
)
from dev.verification_mocks import FixtureVerificationAdapterFactory


def test_fixture_integrations_implement_replaceable_adapter_contracts():
    adapters = FixtureVerificationAdapterFactory().for_scenario("success")

    assert isinstance(adapters.patch_provider, FixPilotPatchProvider)
    assert isinstance(adapters.security_state_provider, SecurityStateProvider)
    assert isinstance(adapters.owasp_result_provider, OwaspResultProvider)
