# Sourced by outbound.sh and inbound.sh, never run alone. Builds the
# redaction table from S3_HOST, OWNER_DOMAINS, EXTRA_REDACT and this host's
# names and addresses, and defines:
#
#   redact             filter: every table value becomes its placeholder
#   check_redacted F   fails if any table value is still in file F
#
# Placeholders: s3test.example.com (the test subdomain), owner-modoboa (the
# owner's domains), vps01 (this host's names), 192.0.2.10 and 2001:db8::10
# (this host's addresses), redacted.example.com (EXTRA_REDACT).
# The certificate fingerprint of the owner's server is dropped too: a
# certificate transparency search would name the domain.
#
# A host name is taken only if it holds a dot or has at least 8 characters:
# a generic short name (mx, mail, backup) would otherwise rewrite provider
# names such as mx.google.com. A skipped name is reported on standard
# error, so the owner can add it to EXTRA_REDACT knowingly.

TAB=$(printf '\t')
REDACT_TABLE=$(mktemp)

{
  printf '%s\t%s\n' "$S3_HOST" s3test.example.com
  for value in $OWNER_DOMAINS; do
    printf '%s\towner-modoboa\n' "$value"
  done
  for value in $(hostname -f 2>/dev/null || true) $(hostname); do
    case $value in
      *.* | ????????*) printf '%s\tvps01\n' "$value" ;;
      *) echo "redact: short host name '$value' left as is; add it to EXTRA_REDACT if it must not appear" >&2 ;;
    esac
  done
  for value in $(hostname -I 2>/dev/null || true); do
    case $value in
      *:*) printf '%s\t2001:db8::10\n' "$value" ;;
      *) printf '%s\t192.0.2.10\n' "$value" ;;
    esac
  done
  for value in ${EXTRA_REDACT:-}; do
    printf '%s\tredacted.example.com\n' "$value"
  done
} | awk -F "$TAB" 'length($1) > 0 { print length($1) FS $0 }' | sort -rn | cut -f 2- > "$REDACT_TABLE"
# Longest value first, so the test subdomain is replaced before the owner
# domain it belongs to.

redact() {
  script=$(while IFS=$TAB read -r value placeholder; do
    escaped=$(printf '%s' "$value" | sed 's/[][\.*^$/]/\\&/g')
    printf 's/\\b%s\\b/%s/gI\n' "$escaped" "$placeholder"
  done < "$REDACT_TABLE")
  sed -e "$script" \
      -e '/"peer":"owner-modoboa"/s/"cert_sha256":"[0-9a-f]*"/"cert_sha256":"redacted"/'
}

check_redacted() {
  leaked=0
  while IFS=$TAB read -r value placeholder; do
    if grep -qiwF -- "$value" "$1"; then
      echo "FAIL: a value replaced by $placeholder is still in the results" >&2
      leaked=1
    fi
  done < "$REDACT_TABLE"
  if grep -qE '"peer":"owner-modoboa".*"cert_sha256":"[0-9a-f]+"' "$1"; then
    echo "FAIL: the owner's certificate fingerprint is still in the results" >&2
    leaked=1
  fi
  return "$leaked"
}
