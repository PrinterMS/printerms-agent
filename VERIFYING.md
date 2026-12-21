# Verifying a release

You can check a release of the PrinterMS Agent in three steps. Step 1 shows that the PrinterMS release workflow signed the list of release files. Step 2 shows that the files you downloaded are on that list. Step 3 shows that the agent binaries are built from the source in this repository.

These steps work for v2.1.0 and later. [Older releases](#older-releases) can be checked with steps 1 and 2 only.

## What you need

- `cosign` 2.0 or later. See [installing cosign](https://docs.sigstore.dev/cosign/system_config/installation/).
- `curl`, `git` and Bash.
- `sha256sum`, or `shasum` on macOS.
- Go 1.21 or later for step 3. The build script downloads the exact toolchain that `go.mod` names.
- Internet access on the computer that runs the checks. The computer that runs the agent needs none of these tools.

## 1. Check the signature

Download the signed list, its signature and the unsigned sums into an empty folder. Set `tag` to the release you want to check.

```sh
tag=v2.1.0
base=https://github.com/PrinterMS/printerms-agent/releases/download/$tag
for file in checksums.txt checksums.txt.sig checksums.txt.pem unsigned-sha256sums.txt; do
	curl -fsSLO "$base/$file"
done
```

Check that the PrinterMS release workflow signed `checksums.txt` for this tag:

```sh
cosign verify-blob \
	--certificate checksums.txt.pem \
	--signature checksums.txt.sig \
	--certificate-identity "https://github.com/PrinterMS/printerms/.github/workflows/agent-release.yml@refs/tags/agent-$tag" \
	--certificate-oidc-issuer https://token.actions.githubusercontent.com \
	checksums.txt
```

Cosign prints `Verified OK`. Cosign 3 also warns that `--certificate` and `--signature` are deprecated, and the check is still valid.

The certificate names the workflow that built the release. It runs in `PrinterMS/printerms`, the private repository where PrinterMS develops the agent, for the tag `agent-vX.Y.Z`. That tag becomes `vX.Y.Z` here.

## 2. Check your downloads

Download the release files you need into the same folder, for example `printerms-agent_linux_amd64.tar.gz`. Then compare them with the signed list:

```sh
sha256sum --check --ignore-missing checksums.txt
```

Each file you downloaded prints `OK`. On macOS, run `shasum -a 256 --check --ignore-missing checksums.txt`.

`checksums.txt` lists the archives, the Linux packages and the raw binaries that agents download as updates, named `printerms-agent_update_<os>_<arch>`.

The Windows Setup is not on that list. Its sums are in `windows-setup-evidence-sha256.txt`, which has its own `.sig` and `.pem` files. Check that file with the `cosign verify-blob` command above, with `windows-setup-evidence-sha256.txt` in place of `checksums.txt`. Then run `sha256sum --check --ignore-missing windows-setup-evidence-sha256.txt`.

The container image is signed with the same workflow identity. Its tag has no leading `v`.

```sh
cosign verify \
	--certificate-identity "https://github.com/PrinterMS/printerms/.github/workflows/agent-release.yml@refs/tags/agent-$tag" \
	--certificate-oidc-issuer https://token.actions.githubusercontent.com \
	"ghcr.io/printerms/printerms-agent:${tag#v}"
```

## 3. Rebuild the binaries

Clone the release tag, build it and compare the result with the release's unsigned sums:

```sh
git clone --quiet --depth 1 --branch "$tag" https://github.com/PrinterMS/printerms-agent.git
printerms-agent/scripts/build.sh "${tag#v}" "$PWD/rebuild"
diff unsigned-sha256sums.txt rebuild/SHA256SUMS && echo "The rebuild matches the release."
```

`scripts/build.sh` builds the five agent binaries for Windows x64, Linux x86-64 and ARM64, and macOS Intel and Apple silicon. It uses the Go toolchain that `go.mod` names and the build values in `release.env`. These values are the public keys that the agent trusts for updates and device definitions, the expected Windows signer and the trust mode. The script deletes the output folder first, then writes the binaries and their `SHA256SUMS`.

## What a match proves

On Linux and macOS, the release binaries are the binaries you built, byte for byte. A raw update binary has the same SHA-256 in `checksums.txt` as your binary for the same platform, and the archives and Linux packages hold that same binary. This loop compares them:

```sh
for target in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
	released=$(awk -v name="printerms-agent_update_$target" '$2 == name { print $1 }' checksums.txt)
	rebuilt=$(awk -v name="printerms-agent_$target" '$2 == name { print $1 }' rebuild/SHA256SUMS)
	if [ -n "$released" ] && [ "$released" = "$rebuilt" ]; then echo "$target matches"; else echo "$target differs"; fi
done
```

PrinterMS does not sign the macOS binaries today. If a later release signs them, they will differ from your build by that signature, as the Windows binary does.

On Windows, the published `.exe` carries an Authenticode signature, so its bytes differ from your build by that signature. In [`.goreleaser.yaml`](.goreleaser.yaml), the release build runs `scripts/check-unsigned.sh` before `scripts/sign-windows.sh`, and stops if the binary it is about to sign differs from `unsigned-sha256sums.txt`. A tool that strips the signature, so that you can compare a downloaded `.exe` yourself, is planned but not built yet.

The rebuild covers the five agent binaries. It does not cover the Windows Setup and its tray app, the macOS installer package or the container image.

## The public rebuild

For every release, PrinterMS starts the [`verify-release`](.github/workflows/verify-release.yml) workflow in this repository. It checks out the tag on a standard GitHub-hosted runner, runs `scripts/build.sh` and compares the result with the release's unsigned sums. The summary of each run lists the rebuilt sums, so you can compare them with `unsigned-sha256sums.txt`. The runs are public on the [workflow's Actions page](https://github.com/PrinterMS/printerms-agent/actions/workflows/verify-release.yml).

PrinterMS offers a release to agents as an update only after its rebuild has passed.

## Older releases

Releases v2.0.0 and earlier are in the archived [PrinterMS/agent-releases](https://github.com/PrinterMS/agent-releases) repository. Their `checksums.txt` is signed with the same workflow identity, so steps 1 and 2 work with `base=https://github.com/PrinterMS/agent-releases/releases/download/$tag`. They have no `unsigned-sha256sums.txt`, and their source is not published, so you cannot rebuild them.
