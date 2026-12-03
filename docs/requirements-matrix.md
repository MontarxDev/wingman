# Requirements matrix for 1.0.2

This page is not an attestation. Feature status is the code and the tests, not a second copy of them here.

Unit tests do not log into a live directory, call Microsoft Graph, open a real websocket, run restic, unlock LUKS, or run OpenSCAP. Component update and revert are covered with a recorded digest. They have not been run against a real newer image than the pin.

## Not done

- Compliance sign-off. `docs/control-matrix.md` is an engineering checklist, not a FERPA, NIST, CIS, or SOC 2 attestation.
