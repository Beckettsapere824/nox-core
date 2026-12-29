#!/usr/bin/env bash
export PATH="/home/rick/lumenplay/.toolchain/bin:$PATH"
export NP_LOCATION=/home/rick/lumenplay/.toolchain/nix-portable-data
cd /home/rick/lumenplay/nox-core
rm -rf "$NP_LOCATION/.nix-portable/emptyroot/homeless-shelter"
nix flake check --no-eval-cache > /tmp/nc-flake-final.log 2>&1
echo $? > /tmp/nc-flake-final.exit
