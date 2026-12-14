#!/bin/sh
set -eu
if [ $# -lt 2 ]; then
	echo "Usage: $0 CREDENTIALS_CSV BUCKETS_CSV [clockboard options]" >&2
	exit 1
fi
abspath() {
	case $1 in
		/*) echo "$1" ;;
		*) echo "$PWD/$1" ;;
	esac
}
credentials=$(abspath "$1")
buckets=$(abspath "$2")
shift 2
cd "$(dirname "$0")"
exec go run -C clockboard . -credentials "$credentials" -buckets "$buckets" -offplot "$PWD/offplot" "$@"
