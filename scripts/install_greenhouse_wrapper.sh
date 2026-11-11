#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "install_greenhouse_wrapper.sh must run as root" >&2
    exit 2
fi

SOURCE_ROOT=${1:-"$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"}
SOURCE_WRAPPER="$SOURCE_ROOT/scripts/greenhouse_wrapper.py"
TARGET_USER=${GREENHOUSE_TARGET_USER:-"${SUDO_USER:-}"}
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = root ]; then
    echo "install_greenhouse_wrapper.sh requires a non-root invoking user" >&2
    exit 2
fi
TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
    echo "invalid target user or home directory: $TARGET_USER" >&2
    exit 2
fi
TOOLS_ROOT=${GREENHOUSE_TOOLS_ROOT:-"$TARGET_HOME/tools"}
CONTROLLER_ROOT="$TOOLS_ROOT/greenhouse-controller"
WRAPPER="$CONTROLLER_ROOT/greenhouse-wrapper"
OFFICIAL_TAG="greenhouse:usenix-eval-jul2023"
SOURCE_TAG="capysix/greenhouse-ae:latest"

command -v docker >/dev/null
[ -f "$SOURCE_WRAPPER" ]

if ! docker image inspect "$OFFICIAL_TAG" >/dev/null 2>&1; then
    if docker image inspect "$SOURCE_TAG" >/dev/null 2>&1; then
        docker tag "$SOURCE_TAG" "$OFFICIAL_TAG"
    else
        echo "Greenhouse image not found; load the official artifact first" >&2
        exit 3
    fi
fi

STAGE=$(mktemp -d "${TOOLS_ROOT}/.greenhouse-controller-stage.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
install -d -o root -g root -m 0755 "$STAGE"
install -m 0755 "$SOURCE_WRAPPER" "$STAGE/greenhouse_wrapper.py"
printf '%s\n' '#!/bin/sh' \
    'set -eu' \
    "exec /usr/bin/python3 \"\$CONTROLLER_ROOT/greenhouse_wrapper.py\" \"\$@\"" \
    > "$STAGE/greenhouse-wrapper"
sed -i "s|\\\$CONTROLLER_ROOT|$CONTROLLER_ROOT|g" \
    "$STAGE/greenhouse-wrapper"
chown root:root "$STAGE/greenhouse-wrapper"
chmod 0755 "$STAGE/greenhouse-wrapper"

OLD="$TOOLS_ROOT/.greenhouse-controller.old.$$"
[ ! -e "$CONTROLLER_ROOT" ] || mv "$CONTROLLER_ROOT" "$OLD"
if ! mv "$STAGE" "$CONTROLLER_ROOT"; then
    [ ! -e "$OLD" ] || mv "$OLD" "$CONTROLLER_ROOT"
    exit 1
fi
rm -rf "$OLD"

echo "installed wrapper: $WRAPPER"
echo "image: $OFFICIAL_TAG"
