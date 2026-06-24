#!/bin/ksh
#
# rblcheck.sh - Monitor public DNS-based blacklists (DNSBLs/RBLs) for your
#               mail server's IP address(es). Written for OpenBSD.
#
# Alerts by email + syslog (and an optional logfile) when an IP is listed.
# Designed to be run from cron. On a clean run it prints nothing, so cron
# stays quiet unless something is wrong.
#
# Requirements:
#   * A DNS lookup tool: dig, drill, or host. OpenBSD base ships none of
#     these, so install one, e.g.:   doas pkg_add ldns-utils   (provides drill)
#   * A working local mailer for alerts. OpenSMTPD is in base and enabled
#     by default, which is enough to deliver mail to a local/remote address.
#
# Exit status: 0 = nothing listed, 1 = at least one IP listed,
#              2 = configuration / environment error.

set -u
umask 077

#============================== CONFIG =================================#

# PUBLIC IP address(es) of your mail server, space-separated. Both IPv4 and
# IPv6 are supported; the address family is detected automatically per entry.
# These must be the addresses the world sees (what your MTA sends from), not
# an RFC1918 / ULA / NAT inside address.
#
# Note: IPv6 coverage varies by blacklist. Lists that are IPv4-only simply
# return "not listed" for an IPv6 query, which is harmless.
IPS="203.0.113.25"

# Where to send alert mail. Leave empty ("") to disable email alerts and
# rely on syslog/logfile only.
ALERT_TO="postmaster@example.com"

# Subject line used for the alert email.
SUBJECT="[RBL ALERT] mail server is on a DNS blacklist"

# Optional logfile, in addition to syslog. Leave empty for syslog only.
LOGFILE="/var/log/rblcheck.log"

# Resolver to query. STRONGLY RECOMMENDED: point this at your own resolver
# (e.g. a local unbound at 127.0.0.1). Leave empty ("") to use the system
# resolver from /etc/resolv.conf.
#
# WARNING: Spamhaus and several other DNSBLs RETURN BOGUS / ERROR ANSWERS
# for queries that arrive via large shared public resolvers (8.8.8.8,
# 1.1.1.1, your ISP's big resolvers, etc.). Always query through your own
# resolver, or results will be unreliable.
RESOLVER="127.0.0.1"

# Set to 1 to also log "not listed" (clean) results. Default 0 = quiet.
VERBOSE=0

# Blacklists to check. Lines may be blank or start with '#' as comments.
# REVIEW THIS LIST PERIODICALLY: DNSBLs come and go (e.g. SORBS was shut
# down in 2024 and must NOT be used). Notes on a few defaults:
#   - zen.spamhaus.org ......... the standard combined Spamhaus zone
#   - b.barracudacentral.org ... requires you to register your resolver IP
#   - *.uceprotect.net ......... level 2/3 can be aggressive; review before
#                                trusting them for alerting
DNSBLS="
zen.spamhaus.org
bl.spamcop.net
b.barracudacentral.org
psbl.surriel.com
ix.dnsbl.manitu.net
dnsbl-1.uceprotect.net
"

#============================ END CONFIG ===============================#


# --- Pick a DNS lookup tool -------------------------------------------
if command -v dig >/dev/null 2>&1; then
	METHOD=dig
elif command -v drill >/dev/null 2>&1; then
	METHOD=drill
elif command -v host >/dev/null 2>&1; then
	METHOD=host
else
	echo "rblcheck: no DNS lookup tool found (need dig, drill, or host)." >&2
	echo "rblcheck: install one, e.g.:  doas pkg_add ldns-utils" >&2
	exit 2
fi

# --- Strip comments / blank lines from the DNSBL list -----------------
DNSBLS=$(echo "$DNSBLS" | sed -e 's/#.*//' -e 's/[[:space:]]*$//' -e '/^$/d')


# logmsg LEVEL MESSAGE...  -> syslog (mail facility) and optional logfile
logmsg() {
	_level=$1
	shift
	_msg="$*"
	logger -t rblcheck -p mail.warning "${_level}: ${_msg}"
	if [ -n "$LOGFILE" ]; then
		echo "$(date '+%Y-%m-%d %H:%M:%S') ${_level}: ${_msg}" >> "$LOGFILE" 2>/dev/null
	fi
}

# reverse_ip4 A.B.C.D  ->  D.C.B.A   (empty output if not valid IPv4)
reverse_ip4() {
	echo "$1" | awk -F. '
		NF == 4 {
			for (i = 1; i <= 4; i++)
				if ($i !~ /^[0-9]+$/ || $i > 255) next
			print $4"."$3"."$2"."$1
		}'
}

# reverse_ip6 ADDR  ->  reversed nibble labels (no .ip6.arpa suffix)
# Expands "::", strips a zone id, pads each group to 4 hex digits, lowercases,
# then reverses all 32 nibbles. Empty output if the address is not valid IPv6.
reverse_ip6() {
	echo "$1" | awk '
	{
		ip = tolower($0)
		gsub(/[\[\]]/, "", ip)     # strip any brackets
		sub(/%.*/, "", ip)         # strip zone id (e.g. %em0)

		dc = index(ip, "::")
		if (dc) {
			left  = substr(ip, 1, dc - 1)
			right = substr(ip, dc + 2)
		} else {
			left  = ip
			right = ""
		}

		nl = (left  == "") ? 0 : split(left,  L, ":")
		nr = (right == "") ? 0 : split(right, R, ":")

		ng = 0
		for (i = 1; i <= nl; i++) g[++ng] = L[i]
		z = 8 - nl - nr
		if (dc  && z < 1)  exit 1   # "::" must cover at least one group
		if (!dc && z != 0) exit 1   # no "::" means exactly 8 groups
		for (i = 1; i <= z;  i++) g[++ng] = "0"
		for (i = 1; i <= nr; i++) g[++ng] = R[i]
		if (ng != 8) exit 1

		full = ""
		for (i = 1; i <= 8; i++) {
			if (g[i] !~ /^[0-9a-f]{1,4}$/) exit 1
			s = g[i]
			while (length(s) < 4) s = "0" s
			full = full s
		}

		out = ""
		for (i = 32; i >= 1; i--)
			out = out substr(full, i, 1) (i > 1 ? "." : "")
		print out
	}'
}

# query TYPE NAME  -> prints bare rdata, one record per line
query() {
	_qtype=$1
	_qname=$2
	case "$METHOD" in
	dig)
		set -- +short +time=5 +tries=2 "$_qname" "$_qtype"
		[ -n "$RESOLVER" ] && set -- @"$RESOLVER" "$@"
		dig "$@" 2>/dev/null
		;;
	drill)
		if [ -n "$RESOLVER" ]; then
			drill "$_qname" "$_qtype" @"$RESOLVER" 2>/dev/null
		else
			drill "$_qname" "$_qtype" 2>/dev/null
		fi | awk -v t="$_qtype" '
			$0 ~ /^;/ { next }
			$4 == t   { $1=$2=$3=$4=""; sub(/^ +/, ""); print }'
		;;
	host)
		if [ -n "$RESOLVER" ]; then
			_out=$(host -t "$_qtype" "$_qname" "$RESOLVER" 2>/dev/null)
		else
			_out=$(host -t "$_qtype" "$_qname" 2>/dev/null)
		fi
		case "$_qtype" in
		A)   echo "$_out" | awk '/has address/ {print $NF}' ;;
		TXT) echo "$_out" | awk '/descriptive text/ {sub(/^.*descriptive text /, ""); print}' ;;
		esac
		;;
	esac
}


# --- Main ------------------------------------------------------------
listed_any=0
report=""

for ip in $IPS; do
	case "$ip" in
	*:*) rev=$(reverse_ip6 "$ip") ;;
	*.*) rev=$(reverse_ip4 "$ip") ;;
	*)   rev="" ;;
	esac
	if [ -z "$rev" ]; then
		logmsg "WARN" "skipping '$ip': not a valid IPv4 or IPv6 address"
		continue
	fi

	for bl in $DNSBLS; do
		qname="${rev}.${bl}"
		answers=$(query A "$qname")

		if [ -z "$answers" ]; then
			[ "$VERBOSE" -eq 1 ] && logmsg "OK" "$ip not listed on $bl"
			continue
		fi

		for a in $answers; do
			case "$a" in
			127.255.255.*)
				# Query-error codes (blocked / rate-limited / wrong
				# resolver), NOT an actual listing.
				logmsg "WARN" "$ip: query error from $bl (got $a) - check RESOLVER / registration"
				;;
			127.*)
				txt=$(query TXT "$qname" | tr '\n' ' ' | sed 's/  */ /g; s/ *$//')
				logmsg "ALERT" "$ip LISTED on $bl ($a)${txt:+ - $txt}"
				report="${report}
  ${ip} listed on ${bl} (${a})${txt:+ : ${txt}}"
				listed_any=1
				;;
			*)
				logmsg "WARN" "$ip: unexpected answer from $bl: $a"
				;;
			esac
		done
	done
done


# --- Alert email if anything was listed ------------------------------
if [ "$listed_any" -eq 1 ] && [ -n "$ALERT_TO" ] && command -v mail >/dev/null 2>&1; then
	{
		echo "One or more of your mail server IP addresses appear on a DNS blacklist."
		echo
		echo "Listings:"
		echo "$report"
		echo
		echo "Host:    $(hostname)"
		echo "Checked: $(date)"
		echo
		echo "Use the blacklist operator's web site to request delisting once the"
		echo "underlying cause (compromise, misconfiguration, spam) is resolved."
	} | mail -s "$SUBJECT" "$ALERT_TO"
fi

exit $listed_any
