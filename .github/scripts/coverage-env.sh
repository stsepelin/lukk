# Sourced only by the two coverage jobs. Prefer the interpreter's existing driver.
export XDEBUG_MODE=coverage
if ! php -r 'exit(extension_loaded("xdebug") || extension_loaded("pcov") ? 0 : 1);'; then
    php_build="$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION, PHP_ZTS ? "-zts" : "-nts";')"
    driver="${XDG_DATA_HOME:-$HOME/.local/share}/lukk/coverage/$php_build"
    if [[ -r "$driver/90-xdebug.ini" ]]; then
        export PHP_INI_SCAN_DIR="${PHP_INI_SCAN_DIR:-}:$driver"
    fi
    if ! php -r 'exit(extension_loaded("xdebug") ? 0 : 1);'; then
        echo "Enable PCOV or Xdebug for PHP $php_build, or configure $driver/90-xdebug.ini." >&2
        exit 1
    fi
fi
