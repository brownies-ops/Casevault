# ADR 0002: Login throttling

**Decision.** Count failed attempts in a 15-minute window on three keys: IP+username (5), IP (20), username (30). Once any trips, credentials are not checked. The message is identical for existing and non-existing accounts.

**Alternatives considered.** django-axes: mature, but adds a dependency and its configuration has changed between major versions. A small in-house implementation keeps the supply-chain surface smaller and is fully covered by our own tests. Trade-off: we carry the maintenance and correctness burden ourselves.

**Trade-offs.**
- A per-username limit lets an attacker lock a victim out temporarily (a denial-of-service). The 30-attempt threshold and 15-minute window limit the damage.
- A per-IP limit can block a whole office behind one NAT address.
- Distributed attacks across many IPs against one account are only slowed by the username key.
- Blocked attempts are not counted, so an attacker cannot extend a block.

**Privacy.** Usernames are stored only as HMAC hashes, because users sometimes type passwords into the username field.
