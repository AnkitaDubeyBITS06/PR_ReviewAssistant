## ADR-001: Database access goes through the repository layer
Request handlers do not open database connections directly.
## ADR-002: Outbound HTTP uses timeouts and verified TLS
Services must fail fast; a hung dependency must not hang our workers.
