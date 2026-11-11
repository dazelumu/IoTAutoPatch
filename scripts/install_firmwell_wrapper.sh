#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "install_firmwell_wrapper.sh must run as root" >&2
    exit 2
fi

SOURCE_ROOT=${1:-"$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"}
SOURCE_WRAPPER="$SOURCE_ROOT/scripts/firmwell_wrapper.py"
TARGET_USER=${FIRMWELL_TARGET_USER:-"${SUDO_USER:-}"}
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = root ]; then
    echo "install_firmwell_wrapper.sh requires a non-root invoking user" >&2
    exit 2
fi
TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
    echo "invalid target user or home directory: $TARGET_USER" >&2
    exit 2
fi
TOOLS_ROOT=${FIRMWELL_TOOLS_ROOT:-"$TARGET_HOME/tools"}
TARGET_ROOT="$TOOLS_ROOT/Firmwell"
CONTROLLER_ROOT="$TOOLS_ROOT/firmwell-controller"
WRAPPER="$CONTROLLER_ROOT/firmwell-wrapper"
REPOSITORY=${FIRMWELL_REPOSITORY:-"https://github.com/qc9c/FIRMWELL.git"}

command -v git >/dev/null
command -v docker >/dev/null
[ -f "$SOURCE_WRAPPER" ]

STAGE=$(mktemp -d "${TOOLS_ROOT}/.firmwell-stage.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM

if [ ! -d "$TARGET_ROOT/.git" ]; then
    git clone --depth 1 "$REPOSITORY" "$STAGE/Firmwell"
else
    git -C "$TARGET_ROOT" rev-parse --verify HEAD >/dev/null
    cp -a "$TARGET_ROOT" "$STAGE/Firmwell"
fi

install -d -o root -g root -m 0755 "$STAGE/firmwell-controller"
install -m 0755 "$SOURCE_WRAPPER" "$STAGE/firmwell-controller/firmwell_wrapper.py"
printf '%s\n' '#!/bin/sh' \
    'set -eu' \
    "exec /usr/bin/python3 \"\$CONTROLLER_ROOT/firmwell_wrapper.py\" \"\$@\"" \
    > "$STAGE/firmwell-controller/firmwell-wrapper"
sed -i "s|\\\$CONTROLLER_ROOT|$CONTROLLER_ROOT|g" \
    "$STAGE/firmwell-controller/firmwell-wrapper"
chown root:root "$STAGE/firmwell-controller/firmwell-wrapper"
chmod 0755 "$STAGE/firmwell-controller/firmwell-wrapper"

OLD="$TOOLS_ROOT/.firmwell-controller.old.$$"
if [ -e "$CONTROLLER_ROOT" ]; then
    mv "$CONTROLLER_ROOT" "$OLD"
fi
if ! mv "$STAGE/firmwell-controller" "$CONTROLLER_ROOT"; then
    [ -e "$OLD" ] && mv "$OLD" "$CONTROLLER_ROOT"
    exit 1
fi
rm -rf "$OLD"

if [ -d "$STAGE/Firmwell" ]; then
    OLD="$TOOLS_ROOT/.Firmwell.old.$$"
    [ ! -e "$TARGET_ROOT" ] || mv "$TARGET_ROOT" "$OLD"
    if ! mv "$STAGE/Firmwell" "$TARGET_ROOT"; then
        [ -e "$OLD" ] && mv "$OLD" "$TARGET_ROOT"
        exit 1
    fi
    rm -rf "$OLD"
fi

echo "installed wrapper: $WRAPPER"
echo "installed repository: $TARGET_ROOT"
