# v3courier

SSLv3 server and certificate toolkit for reviving Nintendo DS online services.

DS games only speak SSL 3.0 with RC4, which modern TLS stacks no longer offer.
v3courier handles that SSL for your game server, either as a relay in front of
it or as a Go package it imports. It also builds and checks certificates the
DS will accept, including for titles that pin their own CA.

Standard library only. SSL 3.0 and RC4 are broken; run this only on the game
ports that need it.

## Commands

```sh
# Relay DS connections to a plaintext backend (PROXY v1 header optional)
v3courier serve -listen :54927,:1004 -backend mognet:9000 \
    -cert technet-001.der -key mognet_key.pem -proxy-protocol

# Pinned-CA titles: append your key to a genuine CA-signed certificate
v3courier cert build -genuine genuine_leaf.der -key mognet_key.pem -generate-key -out technet-001.der

# Check a chain the way the DS SSL library does (exit 0 = accepted)
v3courier cert verify -cert technet-001.der -ca sqex_root_ca.pem -name technet-001 \
    -clear-expired -key mognet_key.pem

# Connect to a running server as a DS would, optionally sending a request
v3courier probe -addr 127.0.0.1:54927 -ca sqex_root_ca.pem -name technet-001 -clear-expired \
    -send-hex 4900000059535344d3000000...
```

`serve` flags: `-handshake-timeout`, `-idle-timeout`, `-shutdown-grace`,
`-capture-dir` (writes each session's plaintext as `*_ds.bin` / `*_srv.bin`),
`-suites`, `-log-level`, `-log-format text|json`. It stops cleanly on
SIGINT/SIGTERM.

## Which certificate does a title need?

- **Titles that trust Nintendo's built-in CAs** (most): no CA:TRUE check is
  done, so a leaf signed by any certificate that chains to a Nintendo CA works
  (the nds-constraint approach). Serve the chain with `-cert leaf.pem,intermediate.pem`.
- **Titles that pin their own CA** (e.g. Final Fantasy III's Mognet): the DS
  checks the signature over the certificate's first element only, but uses the
  last public key it finds. `cert build` appends your key to a genuine
  certificate signed by that CA (taken from a capture of the original server),
  so the signature stays valid and the DS encrypts to your key.

The DS also compares the leaf CN with a name the title sets, and most original
certificates have expired. Final Fantasy III ignores expiry; for other titles
check with `cert verify` (`-date` lets you test with the DS clock set back).

## Using it as a library

`pkg/sslv3` can be imported by a Go game server that wants to speak to DSes
directly instead of sitting behind `v3courier serve`:

```go
import "github.com/littlejug7964/v3courier/pkg/sslv3"

cfg, err := sslv3.LoadConfig([]string{"technet-001.der"}, "mognet_key.pem")
// handle err
raw, err := net.Listen("tcp", ":54927")
// handle err
ln, err := sslv3.NewListener(raw, cfg) // Accept returns *sslv3.Conn
```

Each `*sslv3.Conn` handshakes on first Read or Write; call
`Handshake(ctx)` to control the timeout and log failures.
`errors.Is(err, sslv3.ErrKeysDiffer)` means the DS encrypted to another key,
usually because it rejected the certificate. MogNetGo uses it this way.

## Packages

- `pkg/sslv3`: SSL 3.0 server (and a client for `probe`): RSA key
  exchange, RC4-128-MD5/SHA, certificate chain sent verbatim, constant-time
  checks, no padding oracle. Importable.
- `internal/cps`: model of the DS certificate check, from Final Fantasy III's
  copy of the library. Other titles may differ.
- `internal/certkit`: certificate building.
- `internal/relay`: the relay, with PROXY v1 and captures.

## Testing

```sh
go test -race ./...
```

The known-answer vectors come from an implementation that works with real DS
hardware, and the server has been tested against tlslite-ng, an independent
SSLv3 client.
