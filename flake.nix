{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-parts.follows = "baskingspot/flake-parts";
    baskingspot = {
      url = "github:baskingspot/nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = with inputs.baskingspot.flakeModules; [
        base
        shed
        (zig.fromBuildZon ./build.zig.zon)
      ];

      perSystem =
        { pkgs, config, ... }:
        let
          inherit (pkgs) lean4;
          leanFmt = pkgs.leanPackages.buildLakePackage {
            pname = "lean-fmt";
            version = "4.37.0";

            src = pkgs.fetchFromGitHub {
              owner = "jcreinhold";
              repo = "lean-fmt";
              rev = "aa3317a6ccbbf1a5ba45100b18f2e6e396fa0cf3";
              hash = "sha256-XSHSAO2KCoTBTbBeOpsUCiPnY8m9ZnkGpSNqeUsx9LA=";
            };

            leanPackageName = "«lean-fmt»";
            buildTargets = [ "lean-fmt" ];
            isLibrary = false;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            postInstall = ''
              wrapProgram $out/bin/lean-fmt \
                --set-default LEAN ${pkgs.lib.getExe lean4} \
                --prefix PATH : ${pkgs.lib.makeBinPath [ lean4 ]}
            '';

            meta = {
              description = "Code formatter and linter for Lean 4";
              homepage = "https://github.com/jcreinhold/lean-fmt";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "lean-fmt";
            };
          };
        in
        {
          formatter = pkgs.nixfmt-tree;
          packages.lean-fmt = leanFmt;
          devShells.default = pkgs.mkShell {
            inputsFrom = with config.devShells; [
              base
              shed
              zig
            ];
            packages =
              with pkgs;
              [
                go
                hyperfine
                lean4
                sqlite
                syncthing
              ]
              ++ [ leanFmt ];
          };
        };
    };
}
