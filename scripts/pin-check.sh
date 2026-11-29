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

# Pin every certificate the server presents. Like internal/tlspin, any match
# in the chain passes, so a pinned intermediate survives a leaf renewal.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
openssl s_client -connect "$host:443" -servername "$host" -showcerts </dev/null 2>/dev/null |
	awk -v d="$work" '/-----BEGIN CERTIFICATE-----/{n++; in_cert=1} in_cert{print > (d "/c" n ".pem")} /-----END CERTIFICATE-----/{in_cert=0}'

observed=""
for c in "$work"/c*.pem; do
	[ -f "$c" ] || continue
	pin="sha256/$(openssl x509 -in "$c" -pubkey -noout |
		openssl pkey -pubin -outform der |
		openssl dgst -sha256 -binary | base64)"
	observed="$observed $pin"
	if printf '%s\n' "$expected" | grep -qxF "$pin"; then
		echo "pin OK $host ($pin)"
		exit 0
	fi
done
echo "pin MISMATCH host=$host observed=$(echo "$observed" | sed 's/^ //' | tr ' ' ',') expected=$(printf '%s' "$expected" | tr '\n' ',')"
exit 1
