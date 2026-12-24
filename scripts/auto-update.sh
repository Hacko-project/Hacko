#!/usr/bin/env bash
# Hacko auto update for a Linux hand server (systemd plus Caddy).
#
# Checks origin main. If there is a new commit it pulls fast
# forward only, rebuilds the C++ server, TURN, load tester and Swarm Shield,
# restarts Hacko, and checks it answers on localhost. If the
# build or the health check fails it goes back to the previous
# commit and the previous binaries and restarts again.
#
# It never touches .env, hacko.env, databases, keys or uploads.
# Those are untracked files, and this script never deletes or
# force resets anything. If tracked files on the server have
# local changes, it stops and says so instead of overwriting.
#
# Run by hacko-auto-update.timer every 5 minutes, or by hand:
#   scripts/auto-update.sh
#
# Settings (environment, all optional):
#   HACKO_DIR          checkout folder, default is this script's parent
#   HACKO_BRANCH       branch to follow, default main
#   HACKO_REMOTE       git remote, default origin
#   HACKO_SERVICES     systemd units to restart, default "hacko"
#                      swarm-shield and hacko-turn are restarted too
#                      when they are running
#   HACKO_HEALTH_URL   default http://127.0.0.1:3000/api/health
#   HACKO_BUILD_CMD    replace the build step (tests)
#   HACKO_RESTART_CMD  replace the restart step (tests)
#   HACKO_HEALTH_CMD   replace the health check (tests)

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HACKO_DIR="${HACKO_DIR:-$(dirname "$SCRIPT_DIR")}"
BRANCH="${HACKO_BRANCH:-main}"
REMOTE="${HACKO_REMOTE:-origin}"
SERVICES="${HACKO_SERVICES:-hacko}"
HEALTH_URL="${HACKO_HEALTH_URL:-http://127.0.0.1:3000/api/health}"
BACKUP_DIR="$HACKO_DIR/.auto-update/prev"

log() {
  echo "Hacko update: $*"
}

# git with safe.directory set for this checkout only, so the
# script works when the checkout owner and the runner differ.
git_h() {
  git -c "safe.directory=$HACKO_DIR" -C "$HACKO_DIR" "$@"
}

cd "$HACKO_DIR" || { log "folder $HACKO_DIR not found, stopping."; exit 1; }

# One update at a time. A second run while one is going just exits.
LOCK_FILE="${HACKO_LOCK_FILE:-$HACKO_DIR/.auto-update.lock}"
exec 9>"$LOCK_FILE" || { log "cannot open lock file $LOCK_FILE, stopping."; exit 1; }
if command -v flock >/dev/null 2>&1; then
  if ! flock -n 9; then
    log "another update is already running, skipping."
    exit 0
  fi
fi

if ! git_h rev-parse --git-dir >/dev/null 2>&1; then
  log "$HACKO_DIR is not a git checkout, stopping. Clone the repo there first, see SERVER.md."
  exit 1
fi

CURRENT_BRANCH="$(git_h rev-parse --abbrev-ref HEAD)"
if [ "$CURRENT_BRANCH" != "$BRANCH" ]; then
  log "checkout is on branch $CURRENT_BRANCH, not $BRANCH, stopping."
  exit 1
fi

# Local changes to tracked files would be overwritten by a pull.
# Stop plainly. Untracked files (data, env, keys, uploads) are fine.
if [ -n "$(git_h status --porcelain --untracked-files=no)" ]; then
  log "tracked files on this server have local changes, stopping so nothing is overwritten."
  log "Check with: git -C $HACKO_DIR status"
  exit 1
fi

if ! git_h fetch --quiet "$REMOTE" "$BRANCH"; then
  log "could not fetch $REMOTE $BRANCH, will try again next run."
  exit 1
fi

LOCAL="$(git_h rev-parse HEAD)"
REMOTE_HEAD="$(git_h rev-parse FETCH_HEAD)"

if [ "$LOCAL" = "$REMOTE_HEAD" ]; then
  log "already up to date at $(git_h rev-parse --short HEAD)."
  exit 0
fi

if ! git_h merge-base --is-ancestor "$LOCAL" "$REMOTE_HEAD"; then
  log "this checkout and $REMOTE $BRANCH have split apart, stopping. No force reset, sort it out by hand."
  exit 1
fi

log "new version found: $(git_h rev-parse --short "$LOCAL") to $(git_h rev-parse --short "$REMOTE_HEAD")."

# Keep the working binaries so a bad update can go straight back.
mkdir -p "$BACKUP_DIR"
for bin in hacko-server hacko-turn tools/hacko-loadtest swarm-shield/swarm-shield/swarm-shield-bin; do
  if [ -f "$HACKO_DIR/$bin" ]; then
    mkdir -p "$BACKUP_DIR/$(dirname "$bin")"
    cp -a "$HACKO_DIR/$bin" "$BACKUP_DIR/$bin"
  fi
done
echo "$LOCAL" > "$BACKUP_DIR/commit"

restart_services() {
  if [ -n "${HACKO_RESTART_CMD:-}" ]; then
    eval "$HACKO_RESTART_CMD"
    return $?
  fi
  local units="$SERVICES"
  # Restart Swarm Shield and a separate TURN unit too, when running.
  # TURN started by Hacko itself comes back with the hacko restart.
  for extra in swarm-shield hacko-turn; do
    case " $units " in
      *" $extra "*) ;;
      *)
        if systemctl is-active --quiet "$extra" 2>/dev/null; then
          units="$units $extra"
        fi
        ;;
    esac
  done
  log "restarting: $units"
  if [ "$(id -u)" = "0" ]; then
    # shellcheck disable=SC2086
    systemctl restart $units
  else
    # Needs the sudoers line from SERVER.md. -n so it never hangs
    # waiting for a password inside a timer run.
    # shellcheck disable=SC2086
    sudo -n systemctl restart $units
  fi
}

health_check() {
  if [ -n "${HACKO_HEALTH_CMD:-}" ]; then
    eval "$HACKO_HEALTH_CMD"
    return $?
  fi
  local tries=0
  while [ "$tries" -lt 15 ]; do
    if curl -fsS --max-time 5 "$HEALTH_URL" >/dev/null 2>&1; then
      return 0
    fi
    tries=$((tries + 1))
    sleep 2
  done
  return 1
}

rollback() {
  log "going back to $(git_h rev-parse --short "$LOCAL"). Data, env and uploads stay as they are."
  # --keep refuses if it would overwrite local changes, and only
  # tracked files move. Untracked data is never touched.
  if ! git_h reset --keep --quiet "$LOCAL"; then
    log "rollback of the code failed, check by hand: git -C $HACKO_DIR status"
    return 1
  fi
  for bin in hacko-server hacko-turn tools/hacko-loadtest swarm-shield/swarm-shield/swarm-shield-bin; do
    if [ -f "$BACKUP_DIR/$bin" ]; then
      cp -a "$BACKUP_DIR/$bin" "$HACKO_DIR/$bin"
    fi
  done
  if ! restart_services; then
    log "restart after rollback failed, check: systemctl status hacko"
    return 1
  fi
  if health_check; then
    log "back on the old version and answering."
  else
    log "old version restarted but health check still fails, check: journalctl -u hacko -n 50"
    return 1
  fi
  return 0
}

# Fast forward only. If this fails nothing has been restarted and
# the old version is still running.
if ! git_h pull --ff-only --quiet "$REMOTE" "$BRANCH"; then
  log "pull failed, old version still running, stopping."
  exit 1
fi

build_all() {
  if [ -n "${HACKO_BUILD_CMD:-}" ]; then
    eval "$HACKO_BUILD_CMD"
    return $?
  fi
  log "building C++ server, TURN and load tester."
  if ! make -C "$HACKO_DIR" all; then
    return 1
  fi
  if [ -d "$HACKO_DIR/swarm-shield/swarm-shield" ]; then
    if command -v go >/dev/null 2>&1; then
      log "building Swarm Shield."
      if ! (cd "$HACKO_DIR/swarm-shield/swarm-shield" && go build -o swarm-shield-bin .); then
        return 1
      fi
    else
      log "no Go on this server, Swarm Shield binary left as it is. Hacko works without it."
    fi
  fi
  return 0
}

if ! build_all; then
  log "build failed."
  rollback
  exit 1
fi

if ! restart_services; then
  log "restart failed."
  rollback
  exit 1
fi

if ! health_check; then
  log "new version did not answer at $HEALTH_URL."
  rollback
  exit 1
fi

log "updated to $(git_h rev-parse --short HEAD) and answering. Done."
exit 0
