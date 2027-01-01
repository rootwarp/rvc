# Signed release manifest

Each `v*` tag has one signed manifest. It gives the commit, the toolchain, the digest of the builder image, and the sha256 of each release binary for `linux/amd64`.

| File | Contents |
|---|---|
| `release/allowed_signers` | The public release key. A tag on a commit without this file cannot pass. |
| `release/manifests/<tag>.txt` | The manifest that the tag run of `release.yml` wrote. |
| `release/manifests/<tag>.txt.sig` | The signature of that file. |

The signature is an SSH signature (`ssh-keygen -Y`). The GitHub runner and macOS have OpenSSH, so there is no other tool to download and pin. It also accepts a key on a FIDO hardware token. The current release key is on a hardware token.

One person holds the private key. Do not put it in this repository, in a GitHub secret, or on a runner.

## Make and publish the key (one time)

1. Make the key on a hardware token, for example a YubiKey. The `ssh-keygen` of macOS cannot use a token: it stops with `No FIDO SecurityKeyProvider specified`. Install OpenSSH from Homebrew for this step and for each signature. `brew unlink` keeps the `ssh` of macOS as the default.

   ```bash
   brew install openssh && brew unlink openssh
   /opt/homebrew/opt/openssh/bin/ssh-keygen -t ed25519-sk \
     -O resident -O verify-required -O application=ssh:rvc-release \
     -C '' -f ~/.ssh/rvc-release
   ```

   The private key stays on the token. `~/.ssh/rvc-release` is only a handle, and it is of no use without the token. With `verify-required`, each signature needs the PIN and a touch. With `resident`, `ssh-keygen -K` of the same OpenSSH writes the handle again on a different computer. There is no copy of the key: when you lose the token, replace the key.

   Without a token, use `ssh-keygen -t ed25519 -C '' -f ~/.ssh/rvc-release`, and give the key a passphrase.

2. Write the public key to the repository. The file has only the key type and the key, with no name and no address.

   ```bash
   printf 'release namespaces="rvc-release-manifest" %s\n' \
     "$(cut -d' ' -f1,2 ~/.ssh/rvc-release.pub)" > release/allowed_signers
   ```

3. Merge that file before you make a tag. The check reads the key from the commit of the tag. A tag on a commit without the key cannot pass.

## Sign a release

1. Push the tag. `release.yml` builds the commit on two clean runners, compares the binaries, checks that `cl-verify` refuses a changed trusted setup, and uploads the artifact `release-manifest`. The job `Signed release manifest` then fails, because there is no signature.
2. Find the tag run. `RUN_ID` is the `databaseId` of its row. It is also the number at the end of the address of the run page (`.../actions/runs/<RUN_ID>`). `headSha` must be the commit of the tag. When there is more than one row, use the newest row.

   ```bash
   tag=v1.0.0
   git rev-parse "$tag^{commit}"
   gh run list --workflow release.yml --branch "$tag" --json databaseId,event,headSha,createdAt
   RUN_ID=12345678901 # the databaseId of that row
   ```

3. Download the manifest.

   ```bash
   mkdir -p release/manifests
   gh run download "$RUN_ID" --name release-manifest --dir release/manifests
   mv release/manifests/release-manifest.txt "release/manifests/$tag.txt"
   ```

4. Compare the `commit:` line with the commit of the tag. Do not sign when they are different.

   ```bash
   git rev-parse "$tag^{commit}"
   cat "release/manifests/$tag.txt"
   ```

5. Sign the manifest. This writes `release/manifests/$tag.txt.sig`. Publish that file as `ssh-keygen` wrote it. The check refuses a signature file with other bytes before or after the signature block, and a file that does not end with a newline.

   ```bash
   /opt/homebrew/opt/openssh/bin/ssh-keygen -Y sign -f ~/.ssh/rvc-release \
     -n rvc-release-manifest "release/manifests/$tag.txt"
   ```

   This is the OpenSSH from Homebrew, which a key on a token needs on macOS. For a key in a file, the `ssh-keygen` of the system is sufficient.

6. Merge the two files into `develop`.
7. In the tag run, select **Re-run failed jobs**. The job `Signed release manifest` must pass. GitHub permits this for 30 days after the run. Do the re-run in that time. After that, start the workflow again on the tag. That run builds the binaries again. Its manifest has the same bytes, and the signature stays valid, only while the Alpine packages without a pin are the same ("Get the binaries" gives the cause). When a package changed, the job fails, and that does not show that the release is wrong.

The job `Double build (commit)` reads the commit of the tag one time, and each of the two builders checks out that commit. A builder stops before the build when its checkout is a different commit. Each builder gives the commit that it built, and the job `Compare double build` fails when the two commits differ. Then start the workflow again.

## Get the binaries

The check needs a directory, for example `dist`, that contains the release binaries and no other file. There are two sources.

- The tag run keeps the binaries of its left builder for 30 days, as the artifact `double-build-left`. Find `RUN_ID` as in step 2 of "Sign a release". The download needs a GitHub login.

  ```bash
  gh run download "$RUN_ID" --name double-build-left --dir dist
  ```

- Build them again from the tag. This needs a `linux/amd64` host with Docker and `sudo`. The script makes the user `BUILD_USER`, builds the `builder` stage of `Dockerfile` without a layer cache, and writes the binaries to `OUT_DIR`.

  `scripts/double-build-one.sh` refuses other paths than these. `BUILD_HOME` and `OUT_DIR` are absolute, have three components or more (`/var/lib/rvc-rebuild`, not `/var/rvc-rebuild`), and contain no `..`. `BUILD_HOME` is outside the checkout, and the checkout is outside `BUILD_HOME`. `OUT_DIR` is outside the checkout and outside `BUILD_HOME`. `BUILD_USER` is a lowercase name. The script deletes `BUILD_HOME/work`, `BUILD_HOME/dist` and `OUT_DIR` before it writes them.

  ```bash
  tag=v1.0.0
  git checkout "$tag"
  SOURCE_DATE_EPOCH=$(bash scripts/source-date-epoch.sh) \
    BUILD_HOME=/var/lib/rvc-rebuild BUILD_USER=rvc-rebuild \
    OUT_DIR=/var/tmp/rvc-rebuild/dist bash scripts/double-build-one.sh
  ```

  Then use `/var/tmp/rvc-rebuild/dist` as the directory.

A build that is done a long time after the release can differ. The digest of the builder image pins the compiler and the base packages. But the `cook` stage, from which the `builder` stage starts, installs `clang-dev` and `protoc` with `apk add` and without a version. When Alpine publishes a newer package, a later build uses it, and the binaries can change. Thus a failed check of an old tag with new binaries does not show that the release is wrong. Build again soon after the release, or use the artifact of the tag run.

## Verify a release

Use the directory from "Get the binaries" (`dist` here) and a checkout of the tag:

```bash
tag=v1.0.0
git fetch origin develop --tags
for file in "$tag.txt" "$tag.txt.sig"; do
  git show "origin/develop:release/manifests/$file" > "/tmp/$file"
done
git checkout "$tag"
bash scripts/verify-release-manifest.sh --manifest "/tmp/$tag.txt" dist
```

The command fails when there is no key or no signature, when another key signed, and when the manifest, a file, or the commit is different. A missing file and an extra file fail too. A file name that starts with `-` fails. A signature file that has bytes other than one signature block fails, and so does one without the newline at its end.

## Replace the key

Write the new key to `release/allowed_signers` and merge it before the next tag. An old tag keeps its old key. When the old key is no longer safe, say so in the release notes: a signature with that key proves nothing after that date.
