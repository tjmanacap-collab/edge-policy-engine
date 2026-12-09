# Edge API Security Policy Engine

A policy engine that decides whether to allow each API request. It applies rate limiting, authentication, ownership checks and strict body validation.

## What I built
`EdgePolicy.java`: the per-IP token bucket, authentication and ownership check, schema validation and the order they run in.

## Provided by the course
`Main.java` (trace parser and output), the Makefile and five test traces.

## Build and run
Requires Java 21 and make.

```bash
make test
```

## Sample output
```
DENY req=0 ip=10.0.0.9 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN
DENY req=1 ip=10.0.0.9 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=2 ip=10.0.0.9 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=3 ip=10.0.0.2 user=bob method=POST path=/orders/bob status=200
STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1
```
