# ClawWRT

ClawWRT is strictly a stateless router-side RPC execution agent bridging an authenticated OpenClaw control plane to local OpenWrt tools (`uci`, `wdctlx`, `wg`/`ip`); orchestration state and firmware belong out-of-repo, and MQTT/IPsec remain intentional stubs.

## Build & Check

```sh
make build   # cross-compile arm64 binaries into bin/
make check   # run go vet, go test -race, and shellcheck
```

## License

GPL-3.0 — see [LICENSE](LICENSE).
