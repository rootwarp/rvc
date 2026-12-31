# Signed release manifest

Each `v*` tag has one signed manifest. It gives the commit, the toolchain, the digest of the builder image, and the sha256 of each release binary for `linux/amd64`.

| File | Contents |
|---|---|
| `release/allowed_signers` | The public release key. It does not exist until the maintainer publishes a key. |
| `release/manifests/<tag>.txt` | The manifest that the tag run of `release.yml` wrote. |
| `release/manifests/<tag>.txt.sig` | The signature of that file. |

The signature is an SSH signature (`ssh-keygen -Y`). The GitHub runner and macOS have OpenSSH, so there is no other tool to download and pin. It also accepts a key on a FIDO hardware token.

One person holds the private key. Do not put it in this repository, in a GitHub secret, or on a runner.

## Make and publish the key (one time)

1. Make the key on your own computer, and give it a passphrase. For a hardware token, use `-t ed25519-sk`.

   ```bash
   ssh-keygen -t ed25519 -C '' -f ~/.ssh/rvc-release
   ```

2. Write the public key to the repository. The file has only the key type and the key, with no name and no address.

   ```bash
   printf 'release namespaces="rvc-release-manifest" %s\n' \
     "$(cut -d' ' -f1,2 ~/.ssh/rvc-release.pub)" > release/allowed_signers
   ```

3. Merge that file before you make a tag. The check reads the key from the commit of the tag. A tag on a commit without the key cannot pass.

## Sign a release

1. Push the tag. `release.yml` builds the commit on two clean runners, compares the binaries, checks that `cl-verify` refuses a changed trusted setup, and uploads the artifact `release-manifest`. The job `Signed release manifest` then fails, because there is no signature.
2. Download the manifest. `RUN_ID` is the number of the tag run.

   ```bash
   tag=v1.0.0
   mkdir -p release/manifests
   gh run download "$RUN_ID" --name release-manifest --dir release/manifests
   mv release/manifests/release-manifest.txt "release/manifests/$tag.txt"
   ```

3. Compare the `commit:` line with the commit of the tag. Do not sign when they are different.

   ```bash
   git rev-parse "$tag^{commit}"
   cat "release/manifests/$tag.txt"
   ```

4. Sign the manifest. This writes `release/manifests/$tag.txt.sig`.

   ```bash
   ssh-keygen -Y sign -f ~/.ssh/rvc-release -n rvc-release-manifest "release/manifests/$tag.txt"
   ```

5. Merge the two files into `develop`.
6. In the tag run, select **Re-run failed jobs**. The job `Signed release manifest` must pass. GitHub permits this for 30 days after the run. After that, start the workflow again on the tag. The manifest has the same bytes, so the signature stays valid.

## Verify a release

Put only the release binaries in a directory, for example `dist`. Then use a checkout of the tag:

```bash
tag=v1.0.0
git fetch origin develop --tags
for file in "$tag.txt" "$tag.txt.sig"; do
  git show "origin/develop:release/manifests/$file" > "/tmp/$file"
done
git checkout "$tag"
bash scripts/verify-release-manifest.sh --manifest "/tmp/$tag.txt" dist
```

The command fails when there is no key or no signature, when another key signed, and when the manifest, a file, or the commit is different. A missing file and an extra file fail too.

## Replace the key

Write the new key to `release/allowed_signers` and merge it before the next tag. An old tag keeps its old key. When the old key is no longer safe, say so in the release notes: a signature with that key proves nothing after that date.
