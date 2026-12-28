module github.com/syncthing/syncthing/tools/bepref

go 1.26.2

// Upstream Syncthing v2.2.0 is tag v2.2.0, commit
// 4c7658921531133bfcb7f73679bf4263555d5332. The upstream go.mod has no /v2
// path suffix, so Go rejects the v2.2.0 tag as a module version. This
// pseudo-version resolves to the exact v2.2.0 commit.
require github.com/syncthing/syncthing v1.30.0-rc.1.0.20261208095134-4c7658921531

require (
	buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go v1.36.12-20260825204119-511051f7f437.2 // indirect
	google.golang.org/protobuf v1.36.12
)
