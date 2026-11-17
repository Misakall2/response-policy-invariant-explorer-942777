# Windows environment

Upstream: https://github.com/helmetjs/helmet

Upstream commit: e91d88f6586656531df99816a2e26441feab0e45

Python 3.11.5 and Node.js 24.16.0 are available. Keep local credentials outside this repository.

Install development dependencies with `npm install --ignore-scripts --no-audit --no-fund`. Core tests run with `node node_modules/tsx/dist/cli.mjs --test` followed by the test/*.test.ts files, excluding project-setups.test.ts. The core baseline is 120 passing tests. The separate project-setups packaging tests need native node-zopfli and a Visual Studio C++ toolchain, which is unavailable on this machine. This known packaging limitation does not affect middleware runtime tests. Keep this limitation explicit in any verification report.
