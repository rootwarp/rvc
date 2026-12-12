#!/usr/bin/env bash
# Push each scanned image by digest, then move tags only after every copy
# succeeds. The loops stay out of the workflow run line: check-locked refuses
# a `$` after `(` and a `*` on a line that can spell cargo.

targets=(rvc rvc-signer rvc-keygen ethswarm-bn)
digest() {
  jq -er '.manifests | if length == 1 then .[0].digest else error("not one image") end' "image-$1/index.json"
}
for target in "${targets[@]}"; do
  for arch in amd64 arm64; do
    digest=$(digest "$arch-$target")
    skopeo copy --all --preserve-digests "oci:image-$arch-$target" "docker://$IMAGE_PREFIX/$target@$digest"
  done
done
for target in "${targets[@]}"; do
  image="$IMAGE_PREFIX/$target"
  args=()
  while read -r tag; do
    if [[ $tag == "$image:"* ]]; then args+=(--tag "$tag"); fi
  done <<< "$TAGS"
  for arch in amd64 arm64; do args+=("$image@$(digest "$arch-$target")"); done
  docker buildx imagetools create "${args[@]}"
done
