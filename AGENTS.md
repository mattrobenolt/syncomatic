# Sync-O-Matic

Syncomatic is a Zig implementation of Syncthing’s Block Exchange Protocol for Linux and macOS. The executable currently prints help. Stock Syncthing is the reference peer.

The project tests whether we can build a compatible peer, improve performance and exercise baskingspot libraries in a real application.

## Where notes belong

Put agent work in `docs/slop/`. This includes draft designs, investigations, benchmark logs and handoff notes. Update the relevant note instead of adding a session transcript.

Write everything else for humans. Assume the reader has no chat history. State the decision, explain why it matters and include enough evidence to check it. Do not link readers to agent notes from a README or guide.

Keep this file short. Update it when commands, constraints or project decisions change.

## Working notes

- [Project plan](docs/slop/PLAN.md): proposed scope, independent components and interop tests.
- [Storage investigation](docs/slop/STORAGE.md): observed workload and experiments. SQLite is the baseline. The engine choice remains open.

## Development

Use the Nix shell through `direnv allow` or `nix develop`. Add tools to `flake.nix`, not the global environment. The flake selects Zig from `minimum_zig_version` in `build.zig.zon`.

- `just run --help` runs the CLI.
- `just test` runs the unit tests with `testingx`.
- `just fmt` formats Zig sources.
- `just check` builds the executable and runs tests and lint. Run it before each commit.
- `just release` builds the optimized executable.

Check baskingspot libraries before you write a new primitive. Use `cli.Args` for flags and `stdx.stdio` for CLI output. For performance claims, record the workload, baseline and reproduction command.

## Test isolation

Use disposable folders and fresh identities for interop tests. Never point a test at a live share or reuse a production device key. Keep credentials and private file paths out of fixtures and notes.
