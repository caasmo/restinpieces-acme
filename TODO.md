# acme_cert.go Handle: a broken dns-01 config stays hidden while the certificate is fresh

The request decision runs right after the ACME client is built and returns early
when the staged certificate is still good, so `dns01Entry` and `getDNSProvider`
never run on a skipping job. An unsupported provider name or a missing
`api_token` passes config validation and is only reported when a renewal is
finally due. Move the decision after the dns-01 entry/provider setup so every
run checks the provider.

- `acme_cert.go` — `Handle` (decision placement), `dns01Entry`, `getDNSProvider`
- `restinpieces/config/config_validate.go` — `ValidateAcme` checks only the active-entry count and non-empty credentials
- `restinpieces/config/acme.go` — `AcmeDNS01Entry` comment: the framework does not know the credential field names

# acme_cert: request an ECDSA P-384 leaf key instead of P-256

- `acme_cert.go` — `certificate.ObtainRequest.KeyType` is hardcoded to `certcrypto.EC256`; change it to `certcrypto.EC384` and update the comment above it
- `acme_cert_test.go` — no test asserts the requested key type today
- `go.mod` — lego v5.4.1 already supports `certcrypto.EC384`
- release: commit, tag the next restinpieces-acme version, push the tag
- `writeplay/go.mod` — delete `replace github.com/caasmo/restinpieces-acme => ...`, then `go get github.com/caasmo/restinpieces-acme@<new-tag>` and `go mod tidy`
- force now: `ripc set acme.certificate ""` and `ripc set acme.private_key ""`, then run `go run ./cmd/request-acme-cert -dbpath <prod-db> -agekey <age-key>`
- `restinpieces/cmd/ripc/update_tls.go` — `ripc update tls` moves the staged pair into `server.tls`; reload the app after
- `restinpieces/config/acme.go` — no certificate key-type field; the constant is the only switch
- outside the ARI window this is a non-ARI renewal; one-off is fine, it counts against the 5-per-7-days exact-set limit
