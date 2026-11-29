# Draft: comment on tailscale/tailscale#4597

Status: **drafted, not posted.** The owner posts it by hand on their GitHub account.

Target: https://github.com/tailscale/tailscale/issues/4597 (open, opened 2 May 2022, "FR: tsnet: store TLS certificates in a ipn.StateStore?"). No new issue is needed; this comment adds current facts and a concrete request.

## Title (for reference; the existing issue title is used)

tsnet: certificates and ACME keys bypass a custom ipn.StateStore outside Kubernetes

## Summary

Thanks for this request. It still applies. When `tsnet` runs outside Kubernetes, it writes the TLS certificate, the certificate's private key and the ACME account key as plain files under `Dir\certs` (or the platform equivalent), even when the application supplies a custom `ipn.StateStore`. Applications that keep node state in an encrypted or access-controlled store therefore have to leave these private keys on disk, outside that protection.

## Current behaviour

As read in `feature/acme/certstore.go` on the main branch, last checked against tsnet v1.106.1 (the version listed on pkg.go.dev when this was drafted; the GitHub releases page showed v1.104.7 at the same time, so please check against the current release before posting):

- `getCertStore` chooses the store. A custom `ipn.StateStore` is used for certificates only when `hostinfo.GetEnvType()` reports Kubernetes (`certStateStore`).
- Every other environment uses `certFileStore`, which writes to `certDir()` (`TailscaleVarRoot()` + `/certs`, mode 0700):
  - `<domain>.crt` (0644);
  - `<domain>.key` (0600), the certificate's private key;
  - `acme-account.key.pem` (0600), the ACME account key.
- A `*store.FileStore` or `*mem.Store` always means disk. The choice is hard-coded to environment type, so no option routes certificates through the state store on other platforms.
- There is a TODO in the file, "expand this to other environments?", which suggests the question has been considered.

## Expected behaviour

Certificates and their keys go through the configured `ipn.StateStore` on every platform, or an option makes that happen, for example a `tsnet.Server` field such as `CertStore` (the name is only a suggestion), with the current disk behaviour kept as the default so existing users are not affected.

## Why it matters for embedders

An application that embeds `tsnet` may want to:

- encrypt its state with a platform key store (for example DPAPI on Windows), as it already does for node keys;
- keep a restored or moved machine from reusing keys it should not have;
- rely on file ACLs alone only where it has no alternative.

At present, an embedder that uses a custom state store still has to leave the certificate private key and the ACME account key as plain files, outside its own protection. That is the gap this issue is about.

## Suggested approach

1. Route `certStateStore` through `ipn.StateStore` on all environment types when a custom store is set, keeping `certFileStore` for the default `FileStore`, so no existing behaviour changes.
2. Or add an opt-in `tsnet.Server` option that selects the state store for certificates.
3. Keep the existing key names (`<domain>.crt`, `<domain>.key`, `acme-account.key.pem`) so migration from disk is a simple copy.
4. Document the change in the `tsnet` package docs and in the `StateStore` docs, and note what is stored.

## Testing

The reporter will test a patch against a custom `ipn.StateStore` on Windows 11: check that certificate and key material is written through the store, that restarts reuse a stored certificate without a new Let's Encrypt request, and that the certificate directory stays empty when the store is used.

[Note for owner before posting: the reporter is the owner's project, SoiréeHost. Keep this comment as written. It names no person, account, host or domain, and mentions no security weaknesses beyond what the issue needs.]
