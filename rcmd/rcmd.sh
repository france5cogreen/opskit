#!/usr/bin/env bash
# rcmd.sh — SSH into a list of hosts, run a command, and save results to CSV.
# Exit codes follow the Nagios plugin standard for future monitoring integration.
#
# Usage: ./rcmd.sh --file hosts.txt --user USERNAME [OPTIONS]

set -euo pipefail

# ---------------------------------------------------------------------------
# Exit codes (Nagios-compatible)
# ---------------------------------------------------------------------------
OK=0
WARNING=1
ERROR=2
UNKNOWN=3

STATUS=$OK
MESSAGE=""

# ---------------------------------------------------------------------------
# Terminal colours
# ---------------------------------------------------------------------------
GREEN=$'\033[32m'
YELLOW=$'\033[33m'
RED=$'\033[31m'
CYAN=$'\033[36m'
RESET=$'\033[0m'

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
VERSION="1.5.0"
COMMAND="uptime"
OUTPUT_FILE=""
SEP=","
HOSTS_FILE=""
USERNAME=""
JOBS=20
KEYFILE=""        # SSH private key; when set, key auth is used instead of a password

# Use echo if available, otherwise fall back to printf
if command -v echo >/dev/null 2>&1; then ECHO="echo"; else ECHO="printf"; fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Print status message and exit
the_end() {
  if [[ -z "$MESSAGE" ]]; then
    case "$STATUS" in
      "$OK")      MESSAGE="${GREEN}OK${RESET}" ;;
      "$WARNING") MESSAGE="${YELLOW}WARNING${RESET}" ;;
      "$ERROR")   MESSAGE="${RED}ERROR${RESET}" ;;
      *)        MESSAGE="${CYAN}UNKNOWN${RESET}" ;;
    esac
  fi
  $ECHO "$MESSAGE"
  exit "$STATUS"
}

print_help() {
  $ECHO "Usage:
  ./rcmd.sh --file hosts.txt --user USERNAME [--jobs N] [--command CMD] [--output FILE] [--sep S]

Options:
  -f, --file     FILE   Host list (one IP/hostname per line; '#' lines are ignored)
  -u, --user     USER   SSH username
  -j, --jobs     N      Parallel connections (default: 20)
  -c, --command  CMD    Remote command to run (default: uptime)
  -k, --key      FILE   SSH private key (use key auth instead of a password)
  -o, --output   FILE   Output CSV file (default: <COMMAND>_output.csv)
  -s, --sep      S      CSV separator (default: ',')
  -v, --version         Print version and exit
  -h, --help            Print this help and exit
"
}

# Strip CR, collapse newlines to spaces, escape double quotes — safe for CSV fields
normalize_csv_field() {
  TMP_STR="${TMP_STR//$'\r'/}"
  TMP_STR="${TMP_STR//$'\n'/ }"
  TMP_STR="${TMP_STR//\"/\"\"}"
}

# Shell-quote a string for use inside `sh -lc`
shell_quote_for_sh() {
  QUOTED="$(printf '%q' "$1")"
}

# ---------------------------------------------------------------------------
# Core: run a single SSH command and emit one CSV row
# ---------------------------------------------------------------------------
run_one() {
  local ip="$1" user="$2" pass="$3" cmd="$4" sep="$5"
  [[ -z "$ip" ]] && return 0

  local remote_cmd out rc

  # Special-case uptime: use a portable fallback chain across different OSes
  if [[ "$cmd" == "uptime" ]]; then
    remote_cmd="sh -lc 'if command -v uptime >/dev/null 2>&1; then (uptime -p 2>/dev/null) || uptime; elif [ -r /proc/uptime ]; then awk \"{print int(\\\$1) \\\" seconds\\\"}\" /proc/uptime; else echo N/A; fi'"
  else
    shell_quote_for_sh "$cmd"
    remote_cmd="sh -lc ${QUOTED}"
  fi

  if [[ -n "${KEYFILE:-}" ]]; then
    # Key-based auth: no sshpass, no password prompts.
    out="$(ssh \
        -i "$KEYFILE" \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o GlobalKnownHostsFile=/dev/null \
        -o LogLevel=ERROR \
        -o ConnectTimeout=6 \
        -o BatchMode=yes \
        -o PreferredAuthentications=publickey \
        -o HostKeyAlgorithms=+ssh-rsa \
        -o PubkeyAcceptedAlgorithms=+ssh-rsa \
        -o KexAlgorithms=+diffie-hellman-group14-sha1 \
        "${user}@${ip}" \
        "$remote_cmd" 2>&1 || true)"
    rc=$?
  else
    out="$(sshpass -p "$pass" ssh \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o GlobalKnownHostsFile=/dev/null \
        -o LogLevel=ERROR \
        -o ConnectTimeout=6 \
        -o PreferredAuthentications=password \
        -o NumberOfPasswordPrompts=1 \
        -o HostKeyAlgorithms=+ssh-rsa \
        -o PubkeyAcceptedAlgorithms=+ssh-rsa \
        -o KexAlgorithms=+diffie-hellman-group14-sha1 \
        "${user}@${ip}" \
        "$remote_cmd" 2>&1 || true)"
    rc=$?
  fi

  TMP_STR="$out"
  normalize_csv_field
  out="$TMP_STR"

  if (( rc == 0 )); then
    $ECHO "${ip}${sep}\"${out}\""
  else
    # Classify common SSH errors into readable labels
    local low="${out,,}" msg
    if   [[ "$low" == *"no matching host key type found"* ]]; then msg="ERROR: NO_MATCHING_HOST_KEY (${out})"
    elif [[ "$low" == *"permission denied"* ]];               then msg="ERROR: AUTH_FAILED"
    elif [[ "$low" == *"connection timed out"* ]];            then msg="ERROR: TIMEOUT"
    elif [[ "$low" == *"no route to host"* ]];                then msg="ERROR: NO_ROUTE"
    elif [[ "$low" == *"connection refused"* ]];              then msg="ERROR: REFUSED"
    elif [[ "$low" == *"ssh_exchange_identification"* ]];     then msg="ERROR: SSH_EXCHANGE_FAILED"
    else                                                           msg="ERROR: ${out}"
    fi
    $ECHO "${ip}${sep}\"${msg}\""
  fi
}

# Export so subshells spawned by xargs can see them
export -f run_one normalize_csv_field shell_quote_for_sh
export PASSWORD COMMAND ECHO SEP KEYFILE

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -f|--file)     HOSTS_FILE="$2";  shift 2 ;;
    -u|--user)     USERNAME="$2";    shift 2 ;;
    -j|--jobs)     JOBS="$2";        shift 2 ;;
    -c|--command)  COMMAND="$2";     shift 2 ;;
    -k|--key)      KEYFILE="$2";     shift 2 ;;
    -o|--output)   OUTPUT_FILE="$2"; shift 2 ;;
    -s|--sep)      SEP="$2";         shift 2 ;;
    -v|--version)  $ECHO "$VERSION"; exit $OK ;;
    -h|--help)     print_help;       exit $OK ;;
    *)             MESSAGE="Unknown option: $1"; STATUS=$UNKNOWN; print_help; the_end ;;
  esac
done

# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
if [[ -z "$HOSTS_FILE" || -z "$USERNAME" ]]; then
  MESSAGE="Error: --file and --user are required."
  STATUS=$ERROR; print_help; the_end
fi

if [[ ! -e "$HOSTS_FILE" ]]; then
  MESSAGE="Error: host file '$HOSTS_FILE' not found."; STATUS=$ERROR; the_end
elif [[ ! -r "$HOSTS_FILE" ]]; then
  MESSAGE="Error: host file '$HOSTS_FILE' is not readable."; STATUS=$ERROR; the_end
elif [[ ! -s "$HOSTS_FILE" ]]; then
  MESSAGE="Error: host file '$HOSTS_FILE' is empty."; STATUS=$ERROR; the_end
fi

if ! [[ "$JOBS" =~ ^[0-9]+$ ]] || [[ "$JOBS" -lt 1 ]]; then
  MESSAGE="Error: --jobs must be a positive integer."; STATUS=$ERROR; the_end
fi

# sshpass is only needed for password auth; key auth uses plain ssh.
if [[ -n "$KEYFILE" ]]; then
  REQUIRED_DEPS=(ssh xargs)
  if [[ ! -r "$KEYFILE" ]]; then
    MESSAGE="Error: key file '$KEYFILE' not found or not readable."; STATUS=$ERROR; the_end
  fi
else
  REQUIRED_DEPS=(sshpass ssh xargs)
fi
for dep in "${REQUIRED_DEPS[@]}"; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    MESSAGE="Error: required command '$dep' not found."; STATUS=$ERROR; the_end
  fi
done

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
# With key auth there is no password to read.
if [[ -n "$KEYFILE" ]]; then
  PASSWORD=""
else
  read -s -p "Password for ${USERNAME}: " PASSWORD
  $ECHO ""
fi
export PASSWORD KEYFILE

[[ -z "$OUTPUT_FILE" ]] && OUTPUT_FILE="${COMMAND}_output.csv"

# Write CSV header
$ECHO "IP${SEP}${COMMAND}" > "$OUTPUT_FILE"

# Dispatch one job per host, skipping blank lines and comments
grep -E -v '^\s*(#|$)' "$HOSTS_FILE" | awk '{$1=$1};1' \
  | xargs -P "$JOBS" -n 1 -I {} bash -c 'run_one "$@"' _ {} "$USERNAME" "$PASSWORD" "$COMMAND" "$SEP" \
  >> "$OUTPUT_FILE"

MESSAGE="${GREEN}Done.${RESET} Output saved to: ${OUTPUT_FILE}"
STATUS=$OK
the_end