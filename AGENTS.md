# Sync-O-Matic

Syncomatic is a Zig implementation of Syncthing’s Block Exchange Protocol for Linux and macOS. Stock Syncthing is the reference peer. The main `syncomatic` executable still prints help. A separate `syncomatic-pull` executable implements the one-file pull proof and experimental sandbox modes (`--sync` dials, `--listen` accepts, Linux-only `--watch` keeps a persistent session).

The project tests whether we can build a compatible peer, improve performance and exercise baskingspot libraries in a real application.

## Delegation and review

The lead agent works with Matt on scope and design. Delegate implementation and fixes to subagents. The only exception is an experiment that Matt and the lead agent work on together.

Read `model-guide` before each assignment. Choose the model for the task. Give each worker a clear scope and an independent way to check the result.

Use `design-for-verification` for design and tests. Apply `zig-017` and `tiger-style` to Zig implementation and review.

The lead agent owns integration. Review the diff and run the relevant checks before you accept a worker’s result. Return defects to the worker for correction.

Use `baskingspot/testingx` for Zig fixtures and benchmarks, not just the test runner. Check `fixtures`, `hex`, `b64`, `txtar` and `bench` before you write custom helpers. Include this requirement in worker assignments.

## Where notes belong

Put agent work in `docs/slop/`. This includes draft designs, investigations, benchmark logs and handoff notes. Update the relevant note instead of adding a session transcript.

Write everything else for humans. Assume the reader has no chat history. State the decision, explain why it matters and include enough evidence to check it. Do not link readers to agent notes from a README or guide.

Keep this file short. Update it when commands, constraints or project decisions change.

## Working notes

- [Project plan](docs/slop/PLAN.md): proposed scope, independent components and interop tests.
- [Storage decision](docs/slop/STORAGE.md): use `@import("index").Store` for the three-device metadata index. The pull sandbox uses local slot 0, remote slot 1 and pending slot 2 with immutable SHA objects. Keep SQLite as a test control. The disk format is not stable.

Before subsystem work, check its existing decision or contract. At integration, update relevant notes and resolve or record concrete debt with a revisit trigger in the project plan. At each milestone, review debt, re-evaluate prior designs against evidence and prune stale notes.

## Development

Use the Nix shell through `direnv allow` or `nix develop`. Add tools to `flake.nix`, not the global environment. The flake selects Zig from `minimum_zig_version` in `build.zig.zon` and provides Go for `tools/bepref`, a separate Go module.

Format and lint by language: Zig with `ziglint` and `zig fmt`, Go with `gofmt` and `go vet`, Lean with the Nix-built `lean-fmt` formatter and Lake's builtin linter (`lake lint --builtin-only`; warnings, including `sorry`, are errors). `just fmt` and `just lint` cover all three; the Zig, Go and Lean gates are mandatory in `just check`.

Lean sources live in `proofs/` and build with the Nix-pinned `lean4`/`lake`; do not use elan or add Mathlib. `lean-toolchain` only pins the matching Lean version for `lean-fmt`; it must match the Nix toolchain.

- `just run --help` runs the CLI.
- `just test` runs the Zig unit tests with `testingx`, including the pull client tests. `zig build pull-test` runs only the pull client tests. `just test-go` runs the Go tests in `tools/bepref`. The interop tests skip unless `SYNCOMATIC_PULL` is set.
- `zig build pull` builds `zig-out/bin/syncomatic-pull`. `just interop` builds it, then runs disposable stock Syncthing v2.2.0 and Go peer interop tests. It covers sandbox sync, nested `TestTree` and Linux watch tests. Stock `syncthing` must be on `PATH`. `SYNCOMATIC_SCALE=1` enables scale tests. `SYNCOMATIC_SOAK_ROUNDS=N` enables `TestWatchSoak` with a matching Go timeout. `SYNCOMATIC_SEED` overrides seeded sandbox and soak seeds.
- `zig build pull-scale -Doptimize=fast` builds the experimental Linux `syncomatic-pull-scale` for `TestWatchHundredK`. Use `SYNCOMATIC_100K=1`, `SYNCOMATIC_PULL` and a 26-minute Go timeout. Use disposable watch state only. The normal client still limits each sandbox to 4096 paths.
- `just lean-build` builds the Lean model in `proofs/`; `just lean-lint` checks Lean formatting and Lake's builtin linter there.
- `just fmt` formats Zig, Go and Lean sources.
- `just lint` checks Zig style and formatting, then runs `gofmt` and `go vet` on `tools/bepref`, and checks Lean formatting and lints.
- `just fixtures` regenerates the BEP reference fixtures in `src/bep/testdata`; `just check-fixtures` verifies the committed files.
- `zig build check-store` tests the public storage API without SQLite. With `-Dtarget=aarch64-macos` it compiles the test without execution.
- `zig build write-bench -Doptimize=fast` builds the sustained write benchmark. Run `zig-out/bin/write-bench --help` for the workloads.
- `zig build watch-test` runs only the standalone filesystem watcher tests in `src/fswatch`. `zig build watch-bench -Doptimize=fast && zig-out/bin/watch-bench` builds and runs the isolated watcher benchmark.
- `just check` builds the executable, runs Zig and Go tests, lints, and verifies the committed fixtures. It does not build or run `just interop`. Run it before each commit.
- `just release` builds the optimized executable.
- `just index-bench --engine index --paths 100000` runs the native storage benchmark. Use `--engine sqlite` for the control. Add `--recover` for full journal replay. Add `--recover --checkpoint` for sparse edits and snapshot recovery.

Check baskingspot libraries before you write a new primitive. Use `cli.Args` for flags and `stdx.stdio` for CLI output. For performance claims, record the workload, baseline and reproduction command.

## Test isolation

Use disposable folders and fresh identities for interop tests. Never point a test at a live share or reuse a production device key. Keep credentials and private file paths out of fixtures and notes. The pull proof uses loopback `127.0.0.1`, disposable `syncthing generate` identities and a disposable folder without a persistent database. The sandbox modes use disposable absolute share and state directories, loopback `127.0.0.1` and a `.stfolder` marker in the share. `STATE_DIR` must be private and initially empty. Shares, state and identities persist between rounds while processes restart. Do not edit share files during a one-shot round. Watch edits need an exclusive flock on `STATE_DIR/edit.lock` across edits and forced stock scan. No concurrent uncooperative writers are allowed. Tree tests disable stock `ignorePerms` and keep ignored payloads local. No macOS sandbox runtime has run.
