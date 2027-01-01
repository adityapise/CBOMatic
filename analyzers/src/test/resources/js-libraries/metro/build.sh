#!/bin/bash
# Real Metro builds of this folder with the library packages, on the AWS machine only, in a folder of its own.
#   build.sh <new folder> <node archive, checked> <folder with the .tgz files> <crypto-js>_<node-forge>_<jsencrypt> ...
# For each set of versions (4.2.0_1.4.0_3.5.4) it leaves <new folder>/out/{default,plain}_<set>.{js,modules.txt}, and once
# package-lock.json. `default` is React Native's own setting, `plain` is without inline requires. Nothing goes outside the folder.
set -eu
here=$(cd "$(dirname "$0")" && pwd); new=$1; node=$(realpath "$2"); packages=$(realpath "$3"); shift 3
mkdir "$new"; cd "$new"; new=$PWD
mkdir node app out tmp; tar -xJf "$node" -C node --strip-components=1
export PATH=$new/node/bin:$PATH HOME=$new/tmp TMPDIR=$new/tmp npm_config_cache=$new/tmp/npm NODE_OPTIONS=--max-old-space-size=1500
cp "$here"/*.js app/; cd app; echo '{"name":"metro-try","version":"1.0.0","private":true}' > package.json
# React Native 0.76.9 uses metro ^0.81.0 (@react-native/community-cli-plugin 0.76.9).
npm install --ignore-scripts --no-audit --no-fund --save-exact metro@0.81.5 @react-native/metro-config@0.76.9 @react-native/babel-preset@0.76.9 @babel/core@7.26.10
cp package-lock.json ../out/; node --version
# The three libraries need no other package, so that unpacking is all an install would do.
put() { rm -rf "node_modules/$1"; mkdir "node_modules/$1"; tar -xzf "$packages/$1-$2.tgz" -C "node_modules/$1" --strip-components=1; }
build() { MODULES=$new/out/$1.modules.txt node node_modules/metro/src/cli.js build index.js --platform android --dev false --minify false \
  --max-workers 1 --reset-cache --config metro.config.js --out "$new/out/$1.js"; }
for set in "$@"; do
  IFS=_ read -r crypto forge jsencrypt <<< "$set"
  put crypto-js "$crypto"; put node-forge "$forge"; put jsencrypt "$jsencrypt"
  build "default_$set"; INLINE=0 build "plain_$set"
done
ls -l ../out
