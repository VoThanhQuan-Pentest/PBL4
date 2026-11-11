# AWS demo runtime delta

Base: `27ad79d0fc49e3e04e53c7ec69c32ac09cf98903`. Preserve its backend,
frontend, schema V42 and serving-model numerical parameters. This change adds
only direct gateway TLS/private SOC routing and a bounded numerical-restoration
compatibility correction.

## Gateway contract

- `PREVENTION_TLS_CERT_FILE` and `PREVENTION_TLS_KEY_FILE`: both absent preserves
  HTTP behavior; when configured, both public and management listeners use TLS
  1.2 or newer. Invalid/incomplete certificate configuration fails closed.
- TLS health uses container-loopback `127.0.0.1:8081/healthz`; never publish it.
- TLS deployments return 404 for SOC paths on the public listener. Management
  remains separately published only on host loopback through SSH.
- `PREVENTION_MANAGEMENT_UPSTREAM_HOST` sets a configured internal virtual host
  for management requests. Use the deployment's allowed public hostname.
- Forwarded scheme is generated from the actual connection; forwarding IPs stay
  based on the TCP peer. Nginx trusts only the gateway's dedicated address.

## Primary-model publication

The original model must remain archived unchanged. `adopt-portable-model.py`
creates a separate runtime publication, changing only verifier metadata and the
corresponding integrity hashes. It verifies learned-state equality, identical
calibration bytes and thresholds, and actual restoration with the narrow worker
derivative. It never calls fit or recalibrates.

Numeric restoration accepts at most four ULPs of CPU/libm reconstruction drift,
then installs the persisted center/scale, not newly computed learned values.
The derivative uses the existing serving image and locked dependencies; it does
not rebuild the worker dependency stack.

The original auth-shadow admission binds the original baseline hash. Preserve
that release unchanged and keep shadow disabled for the new publication until
there is independently valid admission evidence; never rewrite old acceptance
receipts to claim a new runtime passed.

## Catalog

`prepare-demo-catalog.py OUTPUT.sql` extracts only catalog DML from the repository
SQL files. Apply to an empty fresh catalog after Flyway, not as a Docker entrypoint
schema. Do not execute legacy account/order/reset fixtures. The installed demo
contains 164 products and 9 variants, with no copied customer data.

Validation performed on AWS: gateway tests; 13 support-state tests; 12 serving
HTTP tests that prohibit fitting; HTTPS/cookie/private SOC/RBAC checks; catalog
API pagination; Nginx-to-Elasticsearch trace/IP evidence; restore into a separate
scratch database. Runtime config and credential values are outside Git.
