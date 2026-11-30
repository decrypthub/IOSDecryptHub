#!/bin/sh
# Run ON the authorized phone. Install the complete product only, never a test App.
set -eu
die() { printf '%s\n' "$*" >&2; exit 64; }
help() {
    cat <<'HELP'
Usage: sh install_deb_only.sh --deb NEW.deb --previous-deb PREVIOUS.deb \
  --backup-dir NEW_ABSOLUTE_DIRECTORY --data-path ABSOLUTE_PATH [--data-path ...] --install
       sh install_deb_only.sh --rollback ABSOLUTE_BACKUP_DIRECTORY

Requires root and the existing package tools on the authorized phone. The caller
must identify the exact previously installed complete package. All requested
data paths must exist: configuration/history snapshots are made before dpkg.
Stop only the product idhjd service first: live SQLite/WAL tar is not a backup.
Rollback reinstalls the preserved previous complete package; it does NOT erase
current history or overwrite it with an older snapshot. The data tar is retained
for explicit recovery. No test App is built, installed, re-signed or launched.
HELP
}
hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
    else die 'SHA-256 tool unavailable'; fi
}
absolute() {
    case "$1" in /*) ;; *) die 'absolute path required' ;; esac
    case "$1" in *'
'*|*/../*|*/..|*/./*|*/.) die 'non-canonical or newline path rejected' ;; esac
}
check_package() {
    [ -f "$1" ] && [ ! -L "$1" ] || die 'package must be an existing regular non-symlink file'
    [ "$(dpkg-deb -f "$1" Package)" = com.iosdecrypthub ] || die 'wrong package identity'
    [ "$(dpkg-deb -f "$1" Architecture)" = "$architecture" ] || die 'wrong package architecture'
}
[ "$#" -gt 0 ] || { help; exit 64; }
new= previous= backup= rollback= install=no paths=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) help; exit 0 ;;
        --deb|--previous-deb|--backup-dir|--data-path|--rollback)
            option=$1; shift; [ "$#" -gt 0 ] || die 'missing option value'; absolute "$1"
            case "$option" in
                --deb) [ -z "$new" ] || die 'duplicate --deb'; new=$1 ;;
                --previous-deb) [ -z "$previous" ] || die 'duplicate --previous-deb'; previous=$1 ;;
                --backup-dir) [ -z "$backup" ] || die 'duplicate --backup-dir'; backup=$1 ;;
                --rollback) [ -z "$rollback" ] || die 'duplicate --rollback'; rollback=$1 ;;
                --data-path)
                    [ "$1" != / ] || die 'refuse whole-filesystem backup'
                    paths="${paths}${paths:+
}${1#/}" ;;
            esac; shift ;;
        --install) install=yes; shift ;;
        *) die 'unknown option' ;;
    esac
done
[ "$(id -u)" = 0 ] || die 'root required; no permission changes attempted'
for tool in dpkg dpkg-deb dpkg-query tar awk pgrep; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
architecture=$(dpkg-query -W -f='${Architecture}' com.iosdecrypthub)
case "$architecture" in iphoneos-arm64|iphoneos-arm64e) ;; *) die 'unrecognized installed product architecture' ;; esac
if pgrep -x idhjd >/dev/null 2>&1; then
    die 'idhjd is running: quiesce only this product service before snapshot/install; no service was changed'
else
    code=$?; [ "$code" = 1 ] || die 'cannot establish that idhjd is quiescent'
fi
if [ -n "$rollback" ]; then
    [ -z "$new$previous$backup$paths" ] && [ "$install" = no ] || die 'rollback cannot be combined with install options'
    [ -d "$rollback" ] && [ ! -L "$rollback" ] || die 'rollback directory unavailable'
    check_package "$rollback/previous.deb"
    [ "$(hash_file "$rollback/previous.deb")" = "$(cat "$rollback/previous.sha256")" ] || die 'preserved previous package hash mismatch'
    printf 'ROLLBACK previous_sha256=%s\n' "$(hash_file "$rollback/previous.deb")"
    # dpkg retains its normal atomic replacement/config-file semantics. No cp to a live executable.
    dpkg -i "$rollback/previous.deb"
    printf 'ROLLBACK package installed; current history preserved; backup=%s\n' "$rollback"
    exit 0
fi
[ -n "$new" ] && [ -n "$previous" ] && [ -n "$backup" ] && [ -n "$paths" ] && [ "$install" = yes ] || die 'all install options and explicit --install required'
[ "$new" != "$previous" ] || die 'candidate and previous package paths must differ'
[ ! -e "$backup" ] && [ ! -L "$backup" ] || die 'backup directory collision; nothing overwritten'
check_package "$new"; check_package "$previous"
installed=$(dpkg-query -W -f='${Version}' com.iosdecrypthub)
[ "$(dpkg-deb -f "$previous" Version)" = "$installed" ] || die 'previous package version does not match installed version'
umask 077
mkdir "$backup"
printf '%s\n' "$paths" > "$backup/data.paths"
while IFS= read -r relative; do
    [ -e "/$relative" ] || die "required data path missing; install not started: /$relative"
    case "$backup/" in "/$relative/"*) die 'backup directory cannot be inside an archived data path' ;; esac
done < "$backup/data.paths"
cp "$new" "$backup/candidate.deb"
cp "$previous" "$backup/previous.deb"
hash_file "$backup/candidate.deb" > "$backup/candidate.sha256"
hash_file "$backup/previous.deb" > "$backup/previous.sha256"
tar -cpf "$backup/data.before.tar" -C / -T "$backup/data.paths"
tar -tf "$backup/data.before.tar" > "$backup/data.members"
hash_file "$backup/data.before.tar" > "$backup/data.before.sha256"
dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' com.iosdecrypthub > "$backup/installed.before.txt"
cp "$0" "$backup/install_deb_only.sh"
printf 'INSTALL candidate_sha256=%s previous_sha256=%s backup=%s\n' "$(cat "$backup/candidate.sha256")" "$(cat "$backup/previous.sha256")" "$backup"
dpkg -i "$backup/candidate.deb"
dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' com.iosdecrypthub > "$backup/installed.after.txt"
printf 'INSTALL package installed; data snapshot retained; rollback: sh %s/install_deb_only.sh --rollback %s\n' "$backup" "$backup"
