# Blood sources for the AiMP message network

The protocol workspace owns the wire decisions and the host ABI. The
published protocol, example packets and bilateral grants retain their
existing meanings. A capability check is a read. The Relay authorizes
the subsequent submission against current state.

## Where to make a change

| Contract | Source | Execution |
|---|---|---|
| Finite decisions | `decisions.blood` and `compile.mjs` | Enumerated at build time, checked against `oracle.json` |
| Addresses, JCS, envelopes, forms, ACLs, receipts and HTTP routes | `network/*.blood` | Shared sources compiled for the consumers listed by `bindings.mjs` |
| Relay and Web | `network.wasm`, `../src/network.worker.ts` | Workerd imports a precompiled module. D1 transactions and Durable Object storage implement its decisions |
| Bridge and MCP | `client/*.blood` with the shared modules | CLI and SDK load the client module through `../src/network.client.ts` |
| Development | `catalog.bytes.json` and `../src/network.node.ts` | Node can verify every surface and generate static plans and browser tables |
| Bridge-only processing | [Bridge build](../../aimp-bridge/blood/README.md) | Private journal and attachment processing use a separate local module |

`network.mjs` collects static calls from the protocol, Bridge, Relay and
Web adapters. The Bridge mirror uses `relay.imports.json` to reproduce
the same exports without a copy of the server. Change the original calls
in the network workspace before syncing the mirror. Keep literal ABI names
and explicitly enumerate any bounded dynamic dispatch. Review generated
exports, signatures and byte changes in the same change as their sources.

## Host contract

* The Wasm modules have no imports. They receive bounded snapshots and
  return values or plans. They cannot perform network, file, credential
  or device operations. Randomness, platform time parsing, JSON scalar
  encoding and cryptographic primitives come from the platform.
* `signatures.mjs` checks declarations and binary signatures. Generated
  TypeScript narrows each call to its input lanes. Use `bloodReal` for
  explicit floating-point facts. The host checks the ABI version and
  validates slice lengths before reading guest memory.
* The ordinary boundary admits at most 1 MiB of input in one call.
  Directory output has a separate 4 MiB allowance. Large HTTP pages,
  private arrays, event allocation and large UTF-16 key sets use bounded
  frames. The host never gives the sorting guest a document's values.
* Selected short scalar calls can reuse a slot. Remove it before entering
  the guest. Restore the initial memory image before reuse. A trap, growth
  or a failed decode discards that slot. Each unbounded or non-reusable
  operation creates its own instance.
* A binding failure or a bad digest fails the operation. The source-only
  loader resolves the appropriate module by its export set. It cannot
  recover a failed decision by asking a different module.
* Preserve the original UTF-8 spelling and signed bytes for verification.
  Test duplicate fields, malformed Unicode, empty and omitted fields,
  number limits, version skew, repeated deliveries and untrusted replies.
  A queued envelope, a durable local copy, an accepted ACK, a signed reply
  and task completion are separate facts.

## Build and review

Use Node 24 with SQLite and the locked pnpm workspace. A normal build
checks the committed artifacts. A source rebuild needs Blood 0.0.30 at
`76630ce8` with store `0a10e4f8` and LLVM's `wasm-ld`. Set `BLOOD_WASM_LD`
if necessary. The compiler uses the frozen offline dependency graph.

```sh
pnpm install --frozen-lockfile
pnpm --filter @aimp-relay/protocol blood:build
pnpm --filter aimp-bridge blood:build
pnpm --filter @aimp-relay/web views:build
pnpm --filter @aimp-relay/protocol blood:reproduce
pnpm --filter aimp-bridge blood:reproduce
pnpm test:all
```

In the standalone Bridge workspace omit the Web command and use
`pnpm typecheck` and `pnpm test`. `packages/web/blood/README.md`
describes the additional component checks in the full workspace.
Verify an offline npm pack in a clean prefix when changing the client.
For Worker changes verify the local JS and Wasm pair through
`scripts/relay-bundle.mjs`. This is a local integrity check. See the
network repository's `AGENTS.md` before any production operation.

### Explicit capabilities and independent rebuilds

The frozen 0.0.30 compiler permits an entry point to request host services
if its package omits `caps`. The messaging manifests specify `caps: []`.
`pure.mjs` constructs the runtime manifests and recognizes only the same
export-only form in the finite and native builds. The OS adapter, not
this module, performs I/O. The separate SerumUI build retains its locked
UI dependencies and callback declaration.

The protocol's `blood:reproduce` also checks six individual requests
for host services. Each fixture must typecheck with exactly its requested
capability, then fail with `service_wiring` for that capability without
the grant. Neither program runs. Syntax errors, timeouts, a missing
compiler and unrelated diagnostics are failures. Regular CI checks the
manifest, lock data and generated modules without installing a compiler.

For an independent comparison, run both reproduction commands from two
clean checkouts of the same revision. Each build stages its exact source
set in a new directory. Compare both builds with the committed bytes,
including `oracle.json`. Always verify the behavior of the host as well.
An import-free guest cannot prove which caller sent the input or whether
a storage transaction committed.
