# ChainGuard Manual Test Application

This is an intentionally vulnerable Python project for testing ChainGuard.

The project intentionally uses:

- requests==2.25.0
- flask==2.0.0

Expected ChainGuard workflow:

1. Scan the project
2. Detect vulnerable dependency
3. Generate security finding
4. Analyze attack path / blast radius / choke points
5. Generate remediation candidates
6. Calculate minimal fix
7. Preview FixPilot patch
8. Apply patch
9. Verify in sandbox
10. Rescan
11. Produce TrustReceipt