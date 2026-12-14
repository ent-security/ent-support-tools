#!/usr/bin/env bash
#
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ent Security, Inc.
#
# verify-ent-connectivity.sh
# ------------------------------------------------------------------------------
# Checks a machine's connectivity to its ent tenant and pinpoints the common cause
# of failures: a corporate TLS-inspection / Secure Web Gateway / Zero-Trust proxy
# (Cloudflare, Zscaler, Netskope, Palo Alto, Forcepoint, ...) that re-signs HTTPS
# with its own CA.
#
# Two hosts are checked:
#   admin API  - what the operator portal talks to. Interception there breaks the
#                portal in browsers that do not trust the proxy CA ("the portal
#                loads but every request CORS-fails").
#   ingest     - what endpoint agents report to. Agents authenticate with a client
#                certificate (mTLS). A proxy that terminates TLS cannot present
#                that certificate, so interception breaks every agent request even
#                when the proxy CA is trusted. Only a do-not-inspect bypass fixes it.
#
# SAFE / READ-ONLY: it only issues GET and OPTIONS requests and TLS handshakes to
# *your own* tenant endpoints. It sends no credentials and changes nothing.
#
# USAGE
#   ./verify-ent-connectivity.sh <tenant-url> [portal-origin]
#
#   <tenant-url>     Either host works:
#                    - the admin API host, from a failing request in the browser
#                      DevTools -> Network tab:
#                          https://admin.<cluster>.<tenant>.prod.ent.ai
#                      Checks the admin API and the ingest host (the same name
#                      without "admin.").
#                    - the ingest host, the "address" of the server entry in the
#                      agent configuration:
#                          https://<cluster>.<tenant>.prod.ent.ai
#                      Checks only the ingest host. Use this on endpoints.
#   [portal-origin]  The portal you log in to. Defaults to https://operator.ent.ai
#
#   Examples:
#     ./verify-ent-connectivity.sh https://admin.abc123def456.11111111-2222-3333-4444-555555555555.prod.ent.ai
#     ./verify-ent-connectivity.sh abc123def456.11111111-2222-3333-4444-555555555555.prod.ent.ai
#
# REQUIRES: bash + curl (present on macOS and Linux; on Windows use Git Bash or WSL).
#           openssl (or LibreSSL) is optional; without it the ingest client-certificate
#           check is skipped.
#
# EXIT CODES: 0 = all clear   1 = problem found   2 = usage error
# ------------------------------------------------------------------------------

set -u

# --- pretty output -----------------------------------------------------------
if [ -t 1 ]; then
  BOLD=$'\033[1m'; RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; BLU=$'\033[36m'; RST=$'\033[0m'
else
  BOLD=""; RED=""; GRN=""; YEL=""; BLU=""; RST=""
fi
PROBLEM=0
section() { printf '\n%s== %s ==%s\n' "$BOLD" "$1" "$RST"; }
pass()    { printf '  %s[ PASS ]%s %s\n' "$GRN" "$RST" "$1"; }
warn()    { printf '  %s[ WARN ]%s %s\n' "$YEL" "$RST" "$1"; PROBLEM=1; }
fail()    { printf '  %s[ FAIL ]%s %s\n' "$RED" "$RST" "$1"; PROBLEM=1; }
info()    { printf '  %s[ info ]%s %s\n' "$BLU" "$RST" "$1"; }

# --- args --------------------------------------------------------------------
if [ $# -lt 1 ]; then
  echo "usage: $0 <tenant-url> [portal-origin]" >&2
  echo "       tenant-url e.g. https://admin.<cluster>.<tenant>.prod.ent.ai (admin API + ingest)" >&2
  echo "                    or https://<cluster>.<tenant>.prod.ent.ai       (ingest only)" >&2
  exit 2
fi

# strip scheme, path, and any :port -> bare host
bare_host() {
  printf '%s' "$1" | sed -e 's#^[a-zA-Z][a-zA-Z0-9+.-]*://##' -e 's#/.*$##' -e 's#:[0-9]*$##'
}

INPUT_HOST=$(bare_host "$1")
PORTAL_HOST=$(bare_host "${2:-https://operator.ent.ai}")
# canonical origin (scheme + host) used for the CORS Origin header
PORTAL_ORIGIN="https://${PORTAL_HOST}"

# The admin API host is the ingest host with an "admin." prefix (both come from the
# tenant's deployment record), so either one names both.
case "$INPUT_HOST" in
  admin.*) ADMIN_HOST="$INPUT_HOST"; INGEST_HOST="${INPUT_HOST#admin.}" ;;
  *)       ADMIN_HOST="";            INGEST_HOST="$INPUT_HOST" ;;
esac

# curl honors HTTPS_PROXY on its own; openssl s_client needs it passed as host:port.
PROXY_RAW="${HTTPS_PROXY:-${https_proxy:-}}"
PROXY_HOSTPORT=""
if [ -n "$PROXY_RAW" ]; then
  PROXY_HOSTPORT=$(printf '%s' "$PROXY_RAW" | sed -e 's#^[a-zA-Z][a-zA-Z0-9+.-]*://##' -e 's#^.*@##' -e 's#/.*$##')
fi

printf '%sent connectivity check%s\n' "$BOLD" "$RST"
if [ -n "$ADMIN_HOST" ]; then
  printf '  admin API host : %s\n' "$ADMIN_HOST"
  printf '  portal origin  : %s\n' "$PORTAL_ORIGIN"
fi
printf '  ingest host    : %s\n' "$INGEST_HOST"
[ -n "$PROXY_HOSTPORT" ] && printf '  HTTPS proxy    : %s\n' "$PROXY_HOSTPORT"
printf '  time (UTC)     : %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S')"

# =============================================================================
# Checks shared by both hosts. Each sets globals the verdict reads:
#   check_tls    -> STRICT_RC (curl exit code as a strict client)
#   check_issuer -> EDGE (direct | inspect | blocked) and VENDOR

resolve_ips() {
  local h="$1"
  if command -v dig >/dev/null 2>&1; then
    dig +short "$h" A 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$'
  elif command -v host >/dev/null 2>&1; then
    host "$h" 2>/dev/null | awk '/has address/{print $NF}'
  elif command -v nslookup >/dev/null 2>&1; then
    nslookup "$h" 2>/dev/null | awk '/^Address: /{print $2}'
  fi
}

check_dns() {
  local h="$1" ips ip o1 r o2 cgnat=0
  ips=$(resolve_ips "$h")
  if [ -z "$ips" ]; then
    # last resort: let curl resolve and report the IP it used
    ips=$(curl -s --max-time 10 -o /dev/null -w '%{remote_ip}' "https://$h/" 2>/dev/null)
  fi
  if [ -z "$ips" ]; then
    fail "could not resolve $h — DNS is blocked/filtered on this network"
    return
  fi
  for ip in $ips; do
    o1=${ip%%.*}; r=${ip#*.}; o2=${r%%.*}
    if [ "$o1" = "100" ] && [ "$o2" -ge 64 ] 2>/dev/null && [ "$o2" -le 127 ] 2>/dev/null; then cgnat=1; fi
  done
  info "resolves to: $(printf '%s ' $ips)"
  if [ "$cgnat" -eq 1 ]; then
    warn "IP is in 100.64.0.0/10 (carrier-grade NAT). Real ent endpoints are public AWS IPs."
    warn "  -> your traffic is being routed through a Zero-Trust/SASE agent (e.g. Cloudflare WARP, Zscaler)."
  else
    pass "resolves to public address(es)"
  fi
}

check_tls() {
  local h="$1" code
  # strict = no -k: fails if the presented cert is not trusted (what a browser or the agent does).
  # curl's exit code drives the diagnosis — exit 60 already distinguishes an untrusted/intercepted cert.
  code=$(curl -s --max-time 15 -o /dev/null -w '%{http_code}' "https://$h/" 2>/dev/null)
  STRICT_RC=$?
  case "$STRICT_RC" in
    0)  pass "TCP+TLS OK; server returned HTTP $code (any status = reached the server); cert trusted by this machine" ;;
    6)  fail "DNS resolution failed (curl 6) — host blocked at the resolver" ;;
    7)  fail "connection refused (curl 7) — a firewall/proxy is rejecting port 443 to this host" ;;
    28) fail "connection timed out (curl 28) — egress firewall is black-holing this host" ;;
    35) fail "TLS handshake failed (curl 35) — a proxy is resetting the TLS connection to this host" ;;
    60) warn "cert NOT trusted by this machine (curl 60) — TLS interception with an untrusted CA (see the issuer check)" ;;
    56) fail "connection reset mid-stream (curl 56) — a proxy/firewall dropped the connection" ;;
    *)  fail "curl exit $STRICT_RC connecting to https://$h/ (see: curl -v https://$h/)" ;;
  esac
}

check_issuer() {
  local h="$1" verb issuer subject expire srv_hdr cf_team cf_dur issuer_lc
  # -k so we can always read the presented cert, even if this machine doesn't trust it.
  verb=$(curl -sv -k --max-time 15 -o /dev/null "https://$h/" 2>&1)
  issuer=$(printf '%s\n' "$verb"  | sed -n 's/^\* .*issuer: //p'  | head -1 | tr -d '\r')
  subject=$(printf '%s\n' "$verb" | sed -n 's/^\* .*subject: //p' | head -1 | tr -d '\r')
  expire=$(printf '%s\n' "$verb"  | sed -n 's/^\* .*expire date: //p' | head -1 | tr -d '\r')
  srv_hdr=$(printf '%s\n' "$verb" | grep -i '^< server:' | head -1 | tr -d '\r')
  cf_team=$(printf '%s\n' "$verb" | grep -i '^< cf-team:' | head -1)
  cf_dur=$(printf '%s\n'  "$verb" | grep -i 'server-timing:.*cfreqdur' | head -1)

  [ -n "$subject" ] && info "cert subject : $subject"
  [ -n "$expire" ]  && info "cert expires : $expire"
  [ -n "$srv_hdr" ] && info "origin server: $(printf '%s' "$srv_hdr" | sed 's/^< //I')"

  VENDOR=""
  EDGE="unknown"
  issuer_lc=$(printf '%s' "$issuer" | tr 'A-Z' 'a-z')
  if [ -z "$issuer" ]; then
    warn "could not read the server certificate (connection likely blocked before TLS)"
    EDGE="blocked"
  else
    info "cert issuer  : $issuer"
    case "$issuer_lc" in
      *amazon*)                        EDGE="direct" ;;
      *cloudflare*)                    EDGE="inspect"; VENDOR="Cloudflare Zero Trust" ;;
      *zscaler*)                       EDGE="inspect"; VENDOR="Zscaler" ;;
      *netskope*)                      EDGE="inspect"; VENDOR="Netskope" ;;
      *palo*alto*|*prisma*)            EDGE="inspect"; VENDOR="Palo Alto" ;;
      *forcepoint*)                    EDGE="inspect"; VENDOR="Forcepoint" ;;
      *mcafee*|*skyhigh*)              EDGE="inspect"; VENDOR="Skyhigh/McAfee" ;;
      *symantec*|*broadcom*|*bluecoat*|*blue?coat*) EDGE="inspect"; VENDOR="Symantec/BlueCoat" ;;
      *fortinet*|*fortigate*)          EDGE="inspect"; VENDOR="Fortinet" ;;
      *sophos*)                        EDGE="inspect"; VENDOR="Sophos" ;;
      *cisco*|*umbrella*|*opendns*)    EDGE="inspect"; VENDOR="Cisco Umbrella" ;;
      *check*point*)                   EDGE="inspect"; VENDOR="Check Point" ;;
      *)                               EDGE="inspect"; VENDOR="a corporate/unknown CA" ;;
    esac

    if [ "$EDGE" = "direct" ]; then
      pass "issued by Amazon — you are connecting DIRECTLY to the ent endpoint (no interception)"
    else
      warn "cert is re-signed by ${VENDOR} — a TLS-inspection proxy is in the path (this is the usual culprit)"
    fi
  fi
  if [ -n "$cf_team" ] || [ -n "$cf_dur" ]; then
    info "Cloudflare Zero Trust headers present in response (cf-team / cfReqDur)"
  fi
}

# =============================================================================
if [ -n "$ADMIN_HOST" ]; then
  section "ADMIN API 1. DNS resolution"
  check_dns "$ADMIN_HOST"

  section "ADMIN API 2. TCP + TLS (as a strict client, like the browser)"
  check_tls "$ADMIN_HOST"
  ADMIN_RC=$STRICT_RC

  section "ADMIN API 3. Certificate issuer  (detects TLS inspection / MITM)"
  check_issuer "$ADMIN_HOST"
  ADMIN_EDGE=$EDGE; ADMIN_VENDOR=$VENDOR

  section "ADMIN API 4. CORS preflight  (is the ent server configured for your portal?)"
  # -k so local trust doesn't mask the server's actual headers.
  CORS=$(curl -s -k --max-time 15 -o /dev/null -D - -X OPTIONS \
    -H "Origin: $PORTAL_ORIGIN" \
    -H "Access-Control-Request-Method: GET" \
    -H "Access-Control-Request-Headers: authorization" \
    "https://$ADMIN_HOST/admin/users/search?size=1" 2>/dev/null)
  CORS_STATUS=$(printf '%s\n' "$CORS" | sed -n '1s#.*\([0-9][0-9][0-9]\).*#\1#p' | head -1)
  ACAO=$(printf '%s\n' "$CORS" | awk 'BEGIN{IGNORECASE=1}/^access-control-allow-origin:/{sub(/^[^:]*:[ ]*/,"");print;exit}' | tr -d '\r')
  if [ -z "$CORS" ]; then
    warn "no response to the CORS preflight (blocked before reaching the server)"
  elif [ "$ACAO" = "$PORTAL_ORIGIN" ] || [ "$ACAO" = "*" ]; then
    pass "server allows your origin (Access-Control-Allow-Origin: $ACAO, preflight HTTP ${CORS_STATUS:-?})"
  elif [ -n "$ACAO" ]; then
    warn "server allows a DIFFERENT origin ($ACAO) than your portal ($PORTAL_ORIGIN) — are you on the right portal URL?"
  else
    info "preflight returned HTTP ${CORS_STATUS:-?} without an Allow-Origin header via this path"
    info "  (if the issuer check showed interception, the proxy may be stripping/altering it)"
  fi

  section "ADMIN API 5. Portal reachability  (control check)"
  P_CODE=$(curl -s --max-time 15 -o /dev/null -w '%{http_code}' "$PORTAL_ORIGIN/" 2>/dev/null)
  P_RC=$?
  if [ "$P_RC" -eq 0 ] && [ -n "$P_CODE" ] && [ "$P_CODE" != "000" ]; then
    pass "portal $PORTAL_ORIGIN reachable (HTTP $P_CODE)"
    if [ "$ADMIN_EDGE" = "inspect" ] || [ "$ADMIN_EDGE" = "blocked" ]; then
      info "portal loads but the admin API is intercepted/blocked -> the failure is specific to the API host, not the network in general"
    fi
  else
    warn "portal $PORTAL_ORIGIN not reachable either (curl $P_RC / HTTP ${P_CODE:-none})"
  fi
fi

# =============================================================================
section "INGEST 1. DNS resolution"
check_dns "$INGEST_HOST"

section "INGEST 2. TCP + TLS (as a strict client, like the agent)"
check_tls "$INGEST_HOST"
INGEST_RC=$STRICT_RC

section "INGEST 3. Certificate issuer  (detects TLS inspection / MITM)"
check_issuer "$INGEST_HOST"
INGEST_EDGE=$EDGE; INGEST_VENDOR=$VENDOR

section "INGEST 4. Client-certificate request  (can agent mTLS reach ent?)"
# The ent ingest load balancer asks every client for a certificate during the TLS
# handshake. A proxy that terminates TLS answers the handshake itself, so the request
# never reaches this machine and the agent's certificate never reaches ent.
# TLS 1.2 because only there does `-state` show the request in both OpenSSL and LibreSSL.
# This sends no certificate: the load balancer accepts the handshake without one.
MTLS="skipped"
if ! command -v openssl >/dev/null 2>&1; then
  info "openssl not installed — skipped (the issuer check above still detects interception)"
elif [ "$INGEST_RC" != "0" ] && [ "$INGEST_RC" != "60" ]; then
  info "skipped — no TLS connection to the ingest host (see INGEST 2)"
else
  PROXY_ARGS=""
  [ -n "$PROXY_HOSTPORT" ] && PROXY_ARGS="-proxy $PROXY_HOSTPORT"
  # shellcheck disable=SC2086  # PROXY_ARGS is empty or two words by design
  HANDSHAKE=$(printf '' | openssl s_client -connect "$INGEST_HOST:443" -servername "$INGEST_HOST" \
    -tls1_2 -state $PROXY_ARGS 2>&1)
  if printf '%s\n' "$HANDSHAKE" | grep -qi 'read server certificate request'; then
    MTLS="requested"
    pass "ent requested a client certificate directly — agent mTLS can complete end-to-end"
  elif printf '%s\n' "$HANDSHAKE" | grep -qi 'BEGIN CERTIFICATE'; then
    MTLS="missing"
    fail "the TLS handshake completed WITHOUT a client-certificate request — something between this"
    fail "  machine and ent terminated TLS, so agents cannot present their certificate"
  else
    info "handshake did not complete through openssl — inconclusive (see INGEST 2 and 3)"
  fi
fi

section "INGEST 5. Health endpoint  (GET /health, as the agent's health check does)"
# -k: the agent does not verify the server certificate on its health check.
H_BODY=$(curl -s -k --max-time 15 -w '\n%{http_code}' "https://$INGEST_HOST/health" 2>/dev/null)
H_RC=$?
H_CODE=$(printf '%s\n' "$H_BODY" | tail -1)
H_BODY=$(printf '%s\n' "$H_BODY" | sed '$d' | tr -s '\r\n\t ' ' ' | cut -c1-120)
if [ "$H_RC" -ne 0 ] || [ -z "$H_CODE" ] || [ "$H_CODE" = "000" ]; then
  fail "GET https://$INGEST_HOST/health failed (curl $H_RC)"
elif [ "$H_CODE" -ge 200 ] && [ "$H_CODE" -lt 300 ]; then
  pass "GET /health -> HTTP $H_CODE ${H_BODY}"
elif [ "$H_CODE" = "407" ]; then
  fail "GET /health -> HTTP 407 — an authenticating proxy is blocking the request"
else
  fail "GET /health -> HTTP $H_CODE — 5xx from a load balancer means the service behind it is unhealthy; 403 often means a web filter"
fi
if [ "$MTLS" = "missing" ] && [ "$H_CODE" = "200" ]; then
  info "/health needs no certificate, so it passes through the proxy; authenticated agent requests do not"
fi

# =============================================================================
section "VERDICT"

if [ -n "$ADMIN_HOST" ]; then
  printf '  %sAdmin API / portal%s\n' "$BOLD" "$RST"
  if [ "$ADMIN_EDGE" = "direct" ] && [ "$ADMIN_RC" = "0" ]; then
    pass "Connectivity is clean end-to-end from this machine."
    echo
    echo "  If the browser STILL fails while this passes, the problem is browser-specific:"
    echo "    - a browser extension / content blocker, or"
    echo "    - Firefox using its own certificate store (see the browser note below)."
  elif [ "$ADMIN_EDGE" = "inspect" ]; then
    echo "  ${BOLD}Root cause: a TLS-inspection proxy (${ADMIN_VENDOR}) is re-signing HTTPS to the ent API host.${RST}"
    echo
    if [ "$ADMIN_RC" = "0" ]; then
      echo "  This machine (curl/OS) TRUSTS that proxy CA, so curl works. But a browser will fail"
      echo "  UNLESS the browser also trusts the proxy CA. Firefox is the usual victim: it keeps its"
      echo "  OWN certificate store, separate from the OS/keychain, so it rejects the re-signed cert and"
      echo "  every request shows \"CORS request did not succeed / NS_ERROR_DOM_BAD_URI\"."
    else
      echo "  This machine does NOT trust the proxy CA (curl also failed), so nothing can connect until"
      echo "  the proxy CA is trusted or interception is disabled for this host."
    fi
    echo
    echo "  ${BOLD}Fix (fastest, per user):${RST}"
    echo "    - Firefox: about:config -> set  security.enterprise_roots.enabled = true"
    echo "               (or import the proxy's CA under Settings > Privacy & Security > Certificates > Authorities)"
    echo "    - Or open the portal in Chrome/Edge/Safari (they use the OS trust store)."
    echo "    - Or test from off the corporate network (e.g. a phone hotspot) to confirm."
    echo
    echo "  ${BOLD}Fix (proper, per IT / proxy admin):${RST}"
    echo "    - Add a Do-Not-Inspect / TLS-decryption bypass for  *.prod.ent.ai  so the genuine"
    echo "      Amazon-issued certificate reaches the browser untouched (no per-user CA work), and/or"
    echo "    - Distribute the proxy's inspection CA to browsers via managed policy (incl. Firefox)."
    echo "    - Ensure no web-filter/DLP policy blocks  *.prod.ent.ai."
  else
    echo "  ${BOLD}The ent API host is not reachable from this machine.${RST}"
    echo "  A firewall / DNS filter / proxy on this network is blocking it. Ask IT to allow  *.prod.ent.ai"
    echo "  (host: $ADMIN_HOST) and re-run. See the FAIL lines above for the exact stage that broke."
  fi
  echo
fi

printf '  %sIngest (endpoint agents)%s\n' "$BOLD" "$RST"
if [ "$INGEST_EDGE" = "inspect" ] || [ "$MTLS" = "missing" ]; then
  if [ -n "$INGEST_VENDOR" ]; then
    echo "  ${BOLD}Root cause: a TLS-inspection proxy (${INGEST_VENDOR}) terminates TLS to the ent ingest host.${RST}"
  else
    echo "  ${BOLD}Root cause: something between this machine and ent terminates TLS to the ingest host.${RST}"
  fi
  echo
  echo "  Agents authenticate with a client certificate during the TLS handshake. The proxy answers"
  echo "  that handshake itself and cannot present the agent's certificate to ent, so every"
  echo "  authenticated agent request fails. Trusting the proxy CA on the endpoint does NOT fix this."
  echo
  echo "  ${BOLD}Fix (per IT / proxy admin):${RST}"
  echo "    - Add a Do-Not-Inspect / TLS-decryption bypass for  $INGEST_HOST"
  echo "      (or  *.prod.ent.ai ) so the agent's TLS session reaches ent untouched."
  echo "    - Ensure no web-filter/DLP policy blocks it."
elif [ "$INGEST_EDGE" = "direct" ] && [ "$INGEST_RC" = "0" ] && [ "$H_CODE" = "200" ]; then
  pass "Connectivity is clean end-to-end from this machine."
  if [ "$MTLS" = "skipped" ]; then
    echo "  (client-certificate check skipped; the issuer check found no interception)"
  fi
  echo
  echo "  The agent runs as a system service and may not use the same proxy settings as this shell."
  echo "  If agents still fail to report, run this from the endpoint as the account the agent runs as."
else
  echo "  ${BOLD}The ent ingest host is not reachable from this machine.${RST}"
  echo "  A firewall / DNS filter / proxy on this network is blocking it. Ask IT to allow  *.prod.ent.ai"
  echo "  (host: $INGEST_HOST) and re-run. See the FAIL lines above for the exact stage that broke."
fi

if [ -n "$ADMIN_HOST" ]; then
  echo
  echo "  ${BOLD}Browser note:${RST} this script tests the OS/curl network path. Browsers can differ —"
  echo "  especially Firefox, which does not use the OS certificate store by default. Always confirm the"
  echo "  fix in the actual browser, and for a deeper look use the browser's DevTools > Network tab."
fi
echo

exit $PROBLEM
