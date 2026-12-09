# Experimental GHE hardening 0017

NOT_QUALIFIED. Laboratory use only. No official release, no promotion of stable branches.

This isolated distribution ref builds the exact 17-commit server candidate from
the frozen Apache patch reference d1aa494679c01cb34ed9bcb7e14c449c83447624.
Client is unchanged. hardening-candidate.json pins both commit/tree identities.
The standard native, Java and browser build/test steps, stage allowlist, checksum
and provenance checks remain in force. The artifact is temporary and is produced
only after successful build steps. This is not L2/L3/L4 qualification; individual
hardening commits and expected behavioral differences require separate review.
The validated qualification-framework ref and main remain untouched.

The AGR updater must consume the exact successful run from this distribution ref,
validate its head SHA and both source pins, and preserve the existing prepare,
deploy and rollback separation. No new systemd isolation profile is installed.
