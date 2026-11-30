{
  description = "Introducer — privacy-preserving hiring protocol models";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              tlaplus
              jdk_headless
              python3
              git
              bash
              shellcheck
              nixfmt
              cargo
              rustc
              rustfmt
              clippy
              just
              nodejs_22
            ];
          };
        }
      );
    };
}
