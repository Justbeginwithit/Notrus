# Self-Hosting Security

Notrus is self-hostable, but relay security depends on deployment configuration.

Endpoint provider choices, limits, and recommended use cases are documented in [endpoint-provider-guide.md](endpoint-provider-guide.md).

## Transport

- Use HTTPS for remote relays.
- Use HTTP only for localhost or local development.
- Configure TLS termination carefully behind reverse proxies.
- Keep `TRUST_PROXY=false` unless the relay is behind a trusted proxy that controls forwarding headers.

## Secrets

- Keep admin tokens, transparency signing keys, TLS keys, and signing credentials outside the repository.
- Restrict filesystem permissions for data and secret directories.
- Rotate secrets after suspected exposure.

## Relay Operator API

The relay operator API is disabled by default. If enabled, it requires a long random token and restricted network exposure.

## Retention

Configure message, attachment, report, and device-event retention for the deployment. Shorter retention reduces post-compromise exposure but can affect usability.

Encrypted attachments use chunked relay storage by default. Operators can tune `MAX_ATTACHMENT_BYTES`, `ATTACHMENT_CHUNK_MAX_BODY_BYTES`, `ATTACHMENT_CHUNK_MAX_PLAINTEXT_BYTES`, and `NOTRUS_ATTACHMENT_CHUNK_DIR`; the default client path supports up to 1 GB per attachment.

## Future Calls

Voice/video calls remain experimental. The relay exposes authenticated opaque call signaling and authenticated ICE-server discovery, and current Android/macOS builds can send signed call offers, answers, rejects, and hangups. A deployment still needs stable cross-platform media transport, lock-screen call UI containment, reliable background delivery or clearly documented platform limits, microphone/audio routing, call notification action hardening, spam controls, call metadata documentation, and IP privacy warnings before users should rely on calls as real audio/video communication.

Call infrastructure environment:

- `NOTRUS_ENABLE_CALL_SIGNALING=false` disables call signaling. Signaling is enabled by default for future-compatible clients.
- `NOTRUS_ENABLE_VOICE_CALLS=true` exposes the voice-call capability flag used by native clients to show signed call signaling controls. It does not mean audio media is connected in this beta. `NOTRUS_ENABLE_VIDEO_CALLS=true` should stay off until native video media ships.
- `NOTRUS_STUN_URLS` is a comma-separated list of `stun:` or `stuns:` URLs.
- `NOTRUS_TURN_URLS` is a comma-separated list of `turn:` or `turns:` URLs.
- Prefer `NOTRUS_TURN_SHARED_SECRET` for short-lived coturn REST credentials. Static `NOTRUS_TURN_USERNAME` plus `NOTRUS_TURN_PASSWORD` is supported only for controlled deployments.
- `NOTRUS_TURN_CREDENTIAL_TTL_MS` defaults to 10 minutes and is clamped between 1 minute and 24 hours.
- `CALL_SIGNAL_RETENTION_MS`, `RATE_CALL_SIGNAL_PER_IP`, `RATE_CALL_SIGNAL_PER_USER`, `RATE_CALL_ICE_PER_IP`, and `RATE_CALL_ICE_PER_USER` control call-signaling and ICE discovery retention/rate limits.

Authenticated clients fetch ICE config from `GET /api/calls/ice-servers`; `?routing=turn-only` omits STUN and fails closed if TURN credentials are missing. `/api/health` reports call capability flags and TURN readiness, but never exposes TURN passwords, shared secrets, or generated credentials. Do not enable voice/video routes without the requirements in [encrypted-calls-roadmap.md](encrypted-calls-roadmap.md).

## Boundary

Self-hosting reduces dependency on a third-party relay operator. It does not remove metadata visible to the relay.

## Witness Transparency

Run a witness when you want an independent observer for relay transparency heads. The current public Notrus deployment uses:

```text
Relay origin:   https://relay.notrus.cloud
Witness origin: https://witness.notrus.cloud
```

Witness behavior, check endpoints, healthy output, and warning signs are documented in [witness-transparency.md](witness-transparency.md).

If the witness is publicly exposed, set `WITNESS_ADMIN_TOKEN` so detailed history endpoints are usable by operators through `X-Notrus-Witness-Admin-Token`. Without this token configured, witness history/admin endpoints fail closed. Keep the public `/api/witness/head` endpoint available for clients unless you also add client-side witness-token support.

## DuckDNS + Caddy

The repository includes a free self-hosting template at `deploy/duckdns-caddy/`.

Use it when you want a normal HTTPS relay without ngrok:

- DuckDNS provides a free `*.duckdns.org` hostname.
- Caddy terminates HTTPS and reverse-proxies to the local relay.
- The relay binds to `127.0.0.1:3000`, so only Caddy is exposed publicly.
- Server-Sent Events work through normal Caddy reverse proxying, unlike Cloudflare Quick Tunnel.

Requirements:

- A Linux host reachable on public TCP ports `80` and `443`.
- A DuckDNS token and chosen subdomain.
- A working Node.js runtime for the relay.
- Caddy installed on the host.

Keep `TRUST_PROXY=true` only when the Node relay is bound to localhost and Caddy is the only public entrypoint.
