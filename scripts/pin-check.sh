#!/bin/sh
# Compare the live Smart-ID TLS SPKI pin against trust/<env>/ expectations.
# Usage: scripts/pin-check.sh demo|production   (BOGUS_PIN=true forces mismatch)
set -eu

env="${1:-}"
case "$env" in
demo | production) ;;
*)
	echo "usage: $0 demo|production" >&2
	exit 64
	;;
esac

dir="trust/$env"
hostfile="$dir/smartid-host.txt"
pinfile="$dir/smartid-tls-pins.txt"
if [ ! -f "$hostfile" ] || [ ! -f "$pinfile" ]; then
	echo "trust files missing for $env"
	exit 2
fi

host="$(head -n 1 "$hostfile" | tr -d ' \r\n')"
expected="$(grep -v '^#' "$pinfile" | grep -v '^[[:space:]]*$' | tr -d '\r' || true)"
if [ "${BOGUS_PIN:-false}" = "true" ]; then
	expected="sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
fi

# The verdict comes from `eidbridge doctor`, which runs internal/tlspin
# against the TLS-verified chain (system roots, hostname): any certificate of
# that chain may match, so a pinned intermediate survives a leaf renewal,
# while a stray pinned certificate sent beside an unrelated chain does not.
pins="$(printf '%s\n' "$expected" | paste -sd, -)"
if [ -z "$pins" ]; then
	# An empty list would resolve to "disabled" and pass without a pin check.
	echo "no pins in $pinfile"
	exit 2
fi
flag=""
[ "$env" = "demo" ] && flag="--demo"
# shellcheck disable=SC2086 # $flag is empty or one word
# Force the environment so an inherited EIDBRIDGE_SMARTID_ENV=mock cannot make
# doctor skip the upstream, and require an explicit "pin ok" result line.
if out="$(EIDBRIDGE_SMARTID_ENV="$env" EIDBRIDGE_SMARTID_TLS_PINS="$pins" go run ./cmd/eidbridge $flag doctor 2>&1)" &&
	printf '%s\n' "$out" | grep -q "^smartid .* $host .* pin ok "; then
	echo "pin OK $host"
	printf '%s\n' "$out"
	exit 0
fi

# Mismatch or error: show what the server presents so the maintainer can
# compare (informational only; pin from a network without TLS interception).
observed="$(openssl s_client -connect "$host:443" -servername "$host" -showcerts </dev/null 2>/dev/null |
	awk '/-----BEGIN CERTIFICATE-----/{c=""; in_cert=1} in_cert{c=c $0 "\n"} /-----END CERTIFICATE-----/{in_cert=0; printf "%s", c | "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 | sed s,^,sha256/,"; close("openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 | sed s,^,sha256/,")}' |
	paste -sd, -)"
echo "pin MISMATCH host=$host presented=$observed expected=$pins"
printf '%s\n' "$out"
exit 1
