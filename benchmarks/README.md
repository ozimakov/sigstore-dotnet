# Benchmarks

[BenchmarkDotNet](https://benchmarkdotnet.org/) suite for the hot paths: offline bundle verification and a full TUF refresh. Fixtures are committed (`Sigstore.Benchmarks/Fixtures`): bundles produced by the library's signing pipeline with test Fulcio/Rekor keys, verified against their test `trusted_root.json`; the TUF benchmark serves the production repository snapshot from `tests/Sigstore.Tests/Fixtures/tuf` from memory. No network is used.

```bash
dotnet run -c Release --project benchmarks/Sigstore.Benchmarks -f net10.0 -- --filter '*'
dotnet run -c Release --project benchmarks/Sigstore.Benchmarks -f net10.0 -- --filter '*Verify*' --job short
```

## Baseline

Commit after v1.1.0 · BenchmarkDotNet 0.15.8 `ShortRun` (ranges: two runs on a shared VM) · .NET 10.0.16, Linux x64 · Intel Xeon 2.10 GHz, 4 cores.

| Benchmark | Mean | Allocated |
|---|---:|---:|
| Verify message signature, 1 MiB artifact | 1.79–1.92 ms | 65.7 KB |
| Verify message signature, digest only | 0.94–1.09 ms | 65.5 KB |
| Verify DSSE in-toto attestation | 1.01 ms | 68.3 KB |
| SHA-256 of 1 MiB (reference) | 0.53–0.66 ms | 56 B |
| Parse bundle JSON | 14.9 µs | 22.2 KB |
| Parse trusted root JSON | 5.5 µs | 7.4 KB |
| TUF refresh + trusted root, no cache (embedded root → 17, timestamp, snapshot, targets) | 2.35–2.90 ms | 307 KB |

A keyless verification costs about 1 ms plus one hash of the artifact: certificate chain, SCT, Rekor SET, inclusion proof, and the signature are a handful of ECDSA verifications. The artifact is hashed once (the message-signature path reuses the digest for the signature check).
