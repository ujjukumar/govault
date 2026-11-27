#!/bin/sh
# Syncs this fork with upstream txchen/govault while keeping fork patches,
# updater identity, signing keys, and release metadata intact.
#
# Environment variables (optional):
#   UPSTREAM_URL   Git URL or remote name (default: upstream, or https://github.com/txchen/govault.git)
#   FORCE_BUMP     Set to "true" to increment the 4th version component even if upstream did not bump
#   SKIP_TESTS     Set to "true" to skip running go test after merging
#   SYNC_ENV_FILE  Optional file to write key=value outputs (SYNCED, VERSION_BUMPED, VERSION, TAG, CONFLICTS)
set -eu

write_out() {
  if [ -n "${SYNC_ENV_FILE:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >> "$SYNC_ENV_FILE"
  fi
}

if [ -n "${SYNC_ENV_FILE:-}" ]; then
  : > "$SYNC_ENV_FILE"
fi

if ! git remote get-url upstream >/dev/null 2>&1; then
  git remote add upstream "${UPSTREAM_URL:-https://github.com/txchen/govault.git}"
fi

git fetch upstream master --tags

ahead="$(git rev-list --count HEAD..upstream/master)"
upstream_sha="$(git rev-parse --short upstream/master)"

fork_version="$(sed -n 's/^version:[[:space:]]*//p' cmd/govault/nsgo.yaml | head -n 1 | tr -d '\r')"
fork_github="$(awk '/^release:/{f=1;next} f && /^[^[:space:]]/{f=0} f && /^[[:space:]]*github:/{sub(/^[^:]*:[[:space:]]*/,""); print; exit}' cmd/govault/nsgo.yaml | tr -d '\r')"
fork_update_key="$(awk '/^updates:/{f=1;next} f && /^[^[:space:]]/{f=0} f && /^[[:space:]]*key:/{sub(/^[^:]*:[[:space:]]*/,""); print; exit}' cmd/govault/nsgo.yaml | tr -d '\r')"
fork_ssh_pub="$(cut -d' ' -f1,2 scripts/release-signing-key.pub | tr -d '\r')"
upstream_version="$(git show upstream/master:cmd/govault/nsgo.yaml | sed -n 's/^version:[[:space:]]*//p' | head -n 1 | tr -d '\r')"

# Base upstream version is the first 3 dotted segments of fork_version (e.g. 0.6.1.1 -> 0.6.1).
fork_base="$(printf '%s' "$fork_version" | awk -F. '{ if (NF >= 4) print $1 "." $2 "." $3; else print $0 }')"

version_bumped="false"
if [ "$upstream_version" != "$fork_base" ]; then
  target_version="${upstream_version}.1"
  version_bumped="true"
elif [ "${FORCE_BUMP:-false}" = "true" ]; then
  patch_num="$(printf '%s' "$fork_version" | awk -F. '{ if (NF >= 4) print $4 + 1; else print 1 }')"
  target_version="${fork_base}.${patch_num}"
  version_bumped="true"
else
  target_version="$fork_version"
fi

apply_fork_metadata() {
  ver="$1"
  today="$(date -u +%Y-%m-%d)"

  # Update cmd/govault/nsgo.yaml with target_version, fork_github, fork_update_key.
  awk -v ver="$ver" -v gh="$fork_github" -v key="$fork_update_key" '
    /^version:[[:space:]]*/ { print "version: " ver; next }
    /^release:[[:space:]]*$/ { in_rel=1; print; next }
    /^updates:[[:space:]]*$/ { in_upd=1; print; next }
    /^[^[:space:]]/ { in_rel=0; in_upd=0 }
    in_rel && /^[[:space:]]*github:[[:space:]]*/ { print "  github: " gh; next }
    in_upd && /^[[:space:]]*key:[[:space:]]*/ { print "  key: " key; next }
    { print }
  ' cmd/govault/nsgo.yaml > cmd/govault/nsgo.yaml.tmp
  mv cmd/govault/nsgo.yaml.tmp cmd/govault/nsgo.yaml

  # Update scripts/install-linux.sh repo, release_key, and header tag.
  awk -v ver="$ver" -v gh="$fork_github" -v pub="$fork_ssh_pub" '
    /^#   curl -fsSL https:\/\/raw\.githubusercontent\.com\// {
      print "#   curl -fsSL https://raw.githubusercontent.com/" gh "/v" ver "/scripts/install-linux.sh | sh"
      next
    }
    /^repo=/ { print "repo=\"" gh "\""; next }
    /^release_key=/ { print "release_key=\"" pub "\""; next }
    { print }
  ' scripts/install-linux.sh > scripts/install-linux.sh.tmp
  chmod +x scripts/install-linux.sh.tmp
  mv scripts/install-linux.sh.tmp scripts/install-linux.sh

  # Ensure scripts/release-signing-key.pub keeps the fork public key.
  printf '%s govault-release\n' "$fork_ssh_pub" > scripts/release-signing-key.pub

  # Add <release version="ver" ...> to metainfo.xml if not already present.
  metainfo="cmd/govault/linux/share/metainfo/dev.txchen.govault.metainfo.xml"
  if ! grep -q "version=\"${ver}\"" "$metainfo"; then
    awk -v ver="$ver" -v dt="$today" '
      /<releases>/ {
        print
        print "    <release version=\"" ver "\" date=\"" dt "\">"
        print "      <description>"
        print "        <p>Fork release with PIN lock and unlock support.</p>"
        print "      </description>"
        print "    </release>"
        next
      }
      { print }
    ' "$metainfo" > "${metainfo}.tmp"
    mv "${metainfo}.tmp" "$metainfo"
  fi
}

if [ "$ahead" -eq 0 ]; then
  if [ "$version_bumped" = "true" ]; then
    apply_fork_metadata "$target_version"
    if [ "${SKIP_TESTS:-false}" != "true" ]; then
      go test ./cmd/... ./internal/...
    fi
    git add cmd/govault/nsgo.yaml scripts/install-linux.sh scripts/release-signing-key.pub cmd/govault/linux/share/metainfo/dev.txchen.govault.metainfo.xml
    git commit -m "chore(release): bump fork version to v${target_version}"
    write_out "SYNCED" "true"
    write_out "VERSION_BUMPED" "true"
    write_out "VERSION" "$target_version"
    write_out "TAG" "v${target_version}"
    exit 0
  fi
  write_out "SYNCED" "false"
  write_out "VERSION_BUMPED" "false"
  write_out "VERSION" "$fork_version"
  write_out "TAG" "v${fork_version}"
  echo "Already up to date with upstream/master (${upstream_sha})."
  exit 0
fi

echo "Merging ${ahead} commit(s) from upstream/master (${upstream_sha})..."
git merge --no-commit --no-ff upstream/master || true

conflicts="$(git diff --name-only --diff-filter=U || true)"
real_conflicts=""
for f in $conflicts; do
  case "$f" in
    cmd/govault/nsgo.yaml|scripts/install-linux.sh|scripts/release-signing-key.pub|cmd/govault/linux/share/metainfo/dev.txchen.govault.metainfo.xml|README.md)
      ;;
    *)
      real_conflicts="${real_conflicts} ${f}"
      ;;
  esac
done

if [ -n "$real_conflicts" ]; then
  echo "Upstream merge has code conflicts:${real_conflicts}" >&2
  write_out "CONFLICTS" "$(printf '%s' "$real_conflicts" | sed 's/^ //')"
  git merge --abort
  exit 2
fi

for f in $conflicts; do
  case "$f" in
    README.md|cmd/govault/nsgo.yaml|scripts/install-linux.sh|cmd/govault/linux/share/metainfo/dev.txchen.govault.metainfo.xml)
      git checkout --theirs "$f"
      git add "$f"
      ;;
    scripts/release-signing-key.pub)
      git checkout --ours "$f"
      git add "$f"
      ;;
  esac
done

apply_fork_metadata "$target_version"

if [ "${SKIP_TESTS:-false}" != "true" ]; then
  if ! go test ./cmd/... ./internal/...; then
    echo "Tests failed after merging upstream/master." >&2
    git merge --abort || true
    exit 3
  fi
fi

git add cmd/govault/nsgo.yaml scripts/install-linux.sh scripts/release-signing-key.pub cmd/govault/linux/share/metainfo/dev.txchen.govault.metainfo.xml
git commit -m "chore(sync): merge upstream (${upstream_sha}) -> v${target_version}"

write_out "SYNCED" "true"
write_out "VERSION_BUMPED" "$version_bumped"
write_out "VERSION" "$target_version"
write_out "TAG" "v${target_version}"
