let
  # Use `niv update` to update nixpkgs.
  # See https://github.com/nmattia/niv/
  sources = import ./nix/sources.nix;

  pkgs = import sources.nixpkgs { config.allowUnfree = true; overlays = [ ]; };

  my-python = pkgs.python3.withPackages (p: with p; [
    click
    email-validator
    packageurl-python
    pygments
    python-frontmatter
    tlsh
    tree-sitter
    tree-sitter-language-pack
    yara-python
  ]);
    
in
pkgs.mkShell {
  buildInputs = with pkgs; [
    my-python
    semgrep
    yara
  ];


}
