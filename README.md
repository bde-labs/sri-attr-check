Saved pages can contain integrity attributes that fail to check their saved assets.

[![Checks](https://github.com/bde-labs/sri-attr-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/sri-attr-check/actions/workflows/checks.yml) · Python 3.9+ · zero dependencies · MIT

## Quickstart

Run directly with `uvx --from git+https://github.com/bde-labs/sri-attr-check sri-attr-check PAGE ASSET_DIR`, or install with `pipx install git+https://github.com/bde-labs/sri-attr-check`. From a checkout, use:

```text
python3 -B -m sri_attr_check samples/clean.html samples/assets
verdict pass
```

Save already-decoded asset bytes, for example with `curl --compressed`. This tool reads local files and does not make a network connection. This is not a browser run.

The match rules come from the W3C Subresource Integrity Working Draft of 20 March 2026, sections 3.3.2 to 3.3.4. Finding codes are local checks: `fail-open`, `mismatch`, `hex-digest`, `url-safe-base64`, `bad-length`, `ignored-weaker`, `no-crossorigin`, `asset-missing`, `no-reference`, and `bad-path`. The `info` code is informational. `no-crossorigin` is reported only when the caller passes the page origin and that origin differs from the absolute URL. The command does not receive a page origin, so it does not report that finding. A `link` is checked only when `rel` is `stylesheet`, `preload`, or `modulepreload`.

## Contributing

Report bugs and request features at https://github.com/bde-labs/sri-attr-check/issues. Ask questions and share ideas at https://github.com/bde-labs/sri-attr-check/discussions.

Run `bash check` from the project directory before submitting changes.
