#!/usr/bin/env bash
# Vault SSH enrollment 1.0-pilot | Ubuntu 20.04 / 22.04 / 24.04
set -Eeuo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
DIR=/etc/ssh/vault-enroll
CONF=/etc/ssh/sshd_config.d/60-vault-enroll.conf
STATE=$DIR/manifest.sha256
SSHD=/usr/sbin/sshd
mode=check; ca=; expected=; group=; sample=; sssd=auto
locals=()
log(){ printf '[Vault SSH] %s\n' "$*"; }
die(){ log "ERROR: $*" >&2; exit 1; }
usage(){ cat <<'HELP'
Vault SSH enrollment 1.0-pilot (Ubuntu 20.04/22.04/24.04)
Usage:
  sudo bash vault-ssh-enroll.sh --check --ca FILE --fingerprint SHA256:... \
       --local admin [--local sysadmin] [--no-sssd | --sssd-group LinuxAdmin --sssd-user USER]
  sudo bash vault-ssh-enroll.sh --apply (same options)
  sudo bash vault-ssh-enroll.sh --status
  sudo bash vault-ssh-enroll.sh --rollback
Default: --check. No changes to existing SSH/PAM/SSSD/sudo policies.
Existing CA/principals directives or managed paths cause a stop; do not use on the existing pilot.
HELP
}
while (($#)); do
 case "$1" in
 --help|-h) usage; exit 0;;
 --check|--apply|--status|--rollback) mode=${1#--}; shift;;
 --ca|--fingerprint|--local|--sssd-group|--sssd-user)
   (($# >= 2)) || die "Missing value for $1"
   case "$1" in --ca) ca=$2;; --fingerprint) expected=$2;; --local) locals+=("$2");; --sssd-group) group=$2; sssd=yes;; --sssd-user) sample=$2;; esac; shift 2;;
 --no-sssd) sssd=no; shift;;
 *) die "Unknown option $1";;
 esac
done
[[ $EUID -eq 0 ]] || die 'Run as root, using an existing session/console.'
for cmd in ssh-keygen getent id awk grep install stat sha256sum flock systemctl runuser sed sort mktemp cp rm rmdir; do command -v "$cmd" >/dev/null || die "Missing $cmd"; done
[[ -x $SSHD ]] || die 'OpenSSH server not installed.'
[[ -d /etc/ssh/sshd_config.d ]] || die 'No SSH drop-in directory; manual review required.'
exec 9>/run/lock/vault-ssh-enroll.lock
flock -n 9 || die 'Another enrollment operation is running.'
field(){ awk -v k="$1" '$1==k { $1=""; sub(/^ /, ""); print; exit }'; }
valid_name(){ [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ ]]; }
secure_dir(){ [[ -d $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] && [[ $((8#$(stat -c %a "$1") & 0022)) -eq 0 ]]; }
secure_dir /etc/ssh && secure_dir /etc/ssh/sshd_config.d || die 'SSH directory ownership or permissions unsafe.'
if [[ $mode == status ]]; then
 if [[ -f $STATE && -f $CONF ]]; then
   sha256sum -c "$STATE" || die 'Managed files changed.'
   "$SSHD" -t
   "$SSHD" -T | grep -E '^(trustedusercakeys|authorizedprincipals(file|command|commanduser)|pubkeyauthentication) '
   ssh-keygen -E sha256 -lf "$DIR/ca.pub"
 else die 'No complete managed enrollment found.'; fi
 exit 0
fi
if [[ $mode == rollback ]]; then
 [[ -f $STATE && ! -L $STATE && -f $CONF && ! -L $CONF ]] || die 'No complete managed enrollment found.'
 sha256sum -c "$STATE" || die 'Managed files modified; manual rollback required.'
 "$SSHD" -t || die 'Current SSH configuration invalid; investigate first.'
 tmp=$(mktemp /run/vault-ssh-rollback.XXXXXX)
 cp -p "$CONF" "$tmp"
 rm -- "$CONF"
 if ! "$SSHD" -t || ! systemctl reload ssh; then
   install -o root -g root -m 644 "$tmp" "$CONF"
   "$SSHD" -t && systemctl reload ssh || log 'WARNING: check service from console immediately.'
   rm -f "$tmp"; die 'Rollback failed; configuration restored where possible.'
 fi
 rm -f "$tmp" "$DIR/ca.pub" "$DIR/local-accounts" "$DIR/sssd-group" "$DIR/principals" "$STATE"
 rmdir "$DIR" || log 'Directory contains other files; retained.'
 log 'Rollback complete. Existing SSH authentication retained.'; exit 0
fi
# Restrict automatic changes to the first approved distribution family.
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} =~ ^(20\.04|22\.04|24\.04)$ ]] || die 'Unsupported OS for automatic enrollment; manual review required.'
[[ ! -e $DIR && ! -L $DIR && ! -e $CONF && ! -L $CONF ]] || die 'Managed path already exists; use --status or review manually.'
[[ -f $ca && -r $ca ]] || die 'Supply the exported public CA with --ca.'
[[ $expected =~ ^SHA256:[A-Za-z0-9+/]+={0,2}$ ]] || die 'Supply the independently verified SHA256 CA fingerprint.'
[[ $(awk 'NF { n++ } END { print n+0 }' "$ca") == 1 ]] || die 'Expected exactly one public CA key.'
read -r ca_type ca_blob _ < <(awk 'NF { print; exit }' "$ca")
[[ $ca_type =~ ^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(256|384|521))$ && $ca_blob =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || die 'Not a supported plain public CA key.'
actual=$(ssh-keygen -E sha256 -lf "$ca" | awk '{print $2}')
[[ $actual == "$expected" ]] || die "CA fingerprint mismatch: $actual"
"$SSHD" -t || die 'Existing SSH syntax invalid.'
systemctl is-active --quiet ssh || die 'ssh.service is not active.'
base=$("$SSHD" -T)
[[ $(field pubkeyauthentication <<<"$base") == yes ]] || die 'PubkeyAuthentication disabled; manual review required.'
for k in trustedusercakeys authorizedprincipalsfile authorizedprincipalscommand authorizedprincipalscommanduser; do
 [[ $(field "$k" <<<"$base") == none ]] || die "Existing $k; manual migration required."
done
# Also catch directives in Match blocks in the standard config files.
shopt -s nullglob
configs=(/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf)
if grep -iEn '^[[:space:]]*(TrustedUserCAKeys|AuthorizedPrincipalsFile|AuthorizedPrincipalsCommand|AuthorizedPrincipalsCommandUser)([[:space:]]|=)' "${configs[@]}"; then
 die 'Existing CA/principals directives detected; manual migration required.'
fi
# Do not assume SSSD is usable merely because a package is installed.
if [[ $sssd == auto ]]; then
 if systemctl is-active --quiet sssd || grep -Eq '^[[:space:]]*(passwd|group):.*[[:space:]]sss([[:space:]]|$)' /etc/nsswitch.conf; then
  die 'SSSD/NSS detected. Explicitly supply --sssd-group and --sssd-user, or --no-sssd for local-only enrollment.'
 fi
 sssd=no
fi
if [[ $sssd == yes ]]; then
 valid_name "$group" && valid_name "$sample" || die 'Supply exact SSSD group and a personal test account.'
 [[ $sample != root && $sample != linux-admin ]] || die 'Reserved personal account name.'
 systemctl is-active --quiet sssd || die 'SSSD not active.'
 [[ $(field usepam <<<"$base") == yes ]] || die 'UsePAM not enabled; manual review required.'
 grp=$(getent -s sss group "$group") || die 'Group not resolved by SSSD.'
 IFS=: read -r gname _ gid _ <<<"$grp"
 [[ $gname == "$group" && $gid =~ ^[0-9]+$ && $gid != 0 ]] || die "Use exact canonical SSSD group name: $gname"
 ! getent -s files group "$gid" >/dev/null || die 'SSSD group GID collides with local group.'
 ! getent -s files passwd "$sample" >/dev/null || die 'Personal test account is also local.'
 record=$(getent -s sss passwd "$sample") || die 'Personal test account not resolved by SSSD.'
 IFS=: read -r canon _ uid _ <<<"$record"
 [[ $canon == "$sample" && $uid =~ ^[0-9]+$ && $uid != 0 ]] || die 'Personal test name or UID invalid.'
 [[ $(getent passwd "$sample") == "$record" ]] || die 'NSS and SSSD account mismatch.'
 ! getent -s files passwd "$uid" >/dev/null || die 'Personal UID collides with local UID.'
 [[ " $(id -G "$sample") " == *" $gid "* ]] || die 'Personal test account not in approved SSSD group.'
 getent -s files passwd nobody >/dev/null || die 'Unprivileged nobody account missing.'
else
 [[ -z $group && -z $sample ]] || die 'SSSD options conflict with local-only mode.'
fi
((${#locals[@]} > 0)) || [[ $sssd == yes ]] || die 'Specify at least one --local account or an SSSD group.'
for u in "${locals[@]}"; do
 valid_name "$u" && [[ $u != root ]] || die "Invalid local account: $u"
 record=$(getent -s files passwd "$u") || die "Local account not found: $u"
 IFS=: read -r canon _ uid _ <<<"$record"
 [[ $canon == "$u" && $uid =~ ^[0-9]+$ && $uid != 0 ]] || die "Invalid local account or UID 0: $u"
 [[ $(getent passwd "$u") == "$record" ]] || die "NSS local account mismatch: $u"
 if [[ $sssd == yes ]] && getent -s sss passwd "$u" >/dev/null; then die "Local/AD name collision: $u"; fi
done
getent -s files passwd nobody >/dev/null || die 'Unprivileged nobody account missing.'
log "OS: Ubuntu $VERSION_ID; CA: $actual; SSSD: $sssd; local accounts: ${locals[*]:-(none)}; group: ${group:-(none)}"
if [[ $mode == check ]]; then log 'Preflight OK. No SSH files changed. Run again with --apply after review.'; exit 0; fi
# Only create new managed files; never edit the main sshd_config.
created=0; committed=0
cleanup(){
 rc=$?
 if ((created && !committed)); then
   log 'Apply failed; removing new configuration and reloading previous SSH configuration.' >&2
   rm -f "$CONF"
   if "$SSHD" -t && systemctl reload ssh; then
     rm -f "$DIR/ca.pub" "$DIR/local-accounts" "$DIR/sssd-group" "$DIR/principals" "$STATE"
     rmdir "$DIR" 2>/dev/null || true
   else log 'WARNING: automatic rollback could not reload SSH; use existing console/session.' >&2; fi
 fi
 exit "$rc"
}
trap cleanup EXIT
install -d -o root -g root -m 755 "$DIR"; created=1
printf '%s %s\n' "$ca_type" "$ca_blob" > "$DIR/ca.pub"
printf '%s\n' "${locals[@]}" | sed '/^$/d' | sort -u > "$DIR/local-accounts"
printf '%s\n' "$group" > "$DIR/sssd-group"
cat > "$DIR/principals" <<'HELPER'
#!/bin/bash
# Runs unprivileged from sshd. No output = no authorized Vault principal.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
D=/etc/ssh/vault-enroll
u=${1:-}
[[ $u =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ && $u != root ]] || exit 0
rec=$(getent passwd "$u") || exit 0
IFS=: read -r canonical _ uid _ <<<"$rec"
[[ $canonical == "$u" && $uid =~ ^[0-9]+$ && $uid != 0 ]] || exit 0
read -r group < "$D/sssd-group" || exit 0
if local_rec=$(getent -s files passwd "$u"); then
 [[ $rec == "$local_rec" ]] || exit 0
 grep -Fxq -- "$u" "$D/local-accounts" || exit 0
 if [[ -n $group ]] && getent -s sss passwd "$u" >/dev/null; then exit 0; fi
 printf '%s\n' linux-admin
 exit 0
fi
[[ -n $group && $u != linux-admin ]] || exit 0
ad_rec=$(getent -s sss passwd "$u") || exit 0
[[ $ad_rec == "$rec" ]] || exit 0
if getent -s files passwd "$uid" >/dev/null; then exit 0; fi
grp=$(getent -s sss group "$group") || exit 0
IFS=: read -r gname _ gid _ <<<"$grp"
[[ $gname == "$group" && $gid =~ ^[0-9]+$ && $gid != 0 ]] || exit 0
if getent -s files group "$gid" >/dev/null; then exit 0; fi
membership=$(id -G "$u") || exit 0
[[ " $membership " == *" $gid "* ]] || exit 0
printf '%s\n' "$u"
HELPER
chown root:root "$DIR"/{ca.pub,local-accounts,sssd-group,principals}
chmod 644 "$DIR"/{ca.pub,local-accounts,sssd-group}
chmod 755 "$DIR/principals"
[[ $(ssh-keygen -E sha256 -lf "$DIR/ca.pub" | awk '{print $2}') == "$expected" ]] || die 'Installed CA fingerprint mismatch.'
cat > "$CONF" <<'CONFIG'
# Managed by vault-ssh-enroll 1.0-pilot. Do not edit without review.
TrustedUserCAKeys /etc/ssh/vault-enroll/ca.pub
AuthorizedPrincipalsFile none
AuthorizedPrincipalsCommand /etc/ssh/vault-enroll/principals %u
AuthorizedPrincipalsCommandUser nobody
CONFIG
chown root:root "$CONF"; chmod 644 "$CONF"
"$SSHD" -t || die 'Candidate configuration invalid.'
verify_effective(){
 local cfg=$1
 [[ $(field trustedusercakeys <<<"$cfg") == "$DIR/ca.pub" &&
    $(field authorizedprincipalsfile <<<"$cfg") == none &&
    $(field authorizedprincipalscommand <<<"$cfg") == "$DIR/principals %u" &&
    $(field authorizedprincipalscommanduser <<<"$cfg") == nobody &&
    $(field pubkeyauthentication <<<"$cfg") == yes ]]
}
verify_effective "$("$SSHD" -T)" || die 'Drop-in not effective or conflicting directives.'
for u in "${locals[@]}"; do
 verify_effective "$("$SSHD" -T -C "user=$u,host=localhost,addr=127.0.0.1")" || die "Unexpected effective config for $u"
 [[ $(runuser -u nobody -- "$DIR/principals" "$u") == linux-admin ]] || die "Local principal test failed for $u"
done
if [[ $sssd == yes ]]; then
 verify_effective "$("$SSHD" -T -C "user=$sample,host=localhost,addr=127.0.0.1")" || die 'Unexpected personal effective config.'
 [[ $(runuser -u nobody -- "$DIR/principals" "$sample") == "$sample" ]] || die 'Personal principal test failed.'
fi
[[ -z $(runuser -u nobody -- "$DIR/principals" root) ]] || die 'Root principal test failed.'
sha256sum "$CONF" "$DIR"/{ca.pub,local-accounts,sssd-group,principals} > "$STATE"
chmod 600 "$STATE"
systemctl reload ssh || die 'SSH reload failed.'
committed=1
log 'Enrollment applied. Keep existing session open and test from a second client.'
log 'Existing password, sudo, PAM, SSSD and authorized_keys settings were not changed.'
