#!/bin/sh
# Samples the anonymous resident memory (RssAnon: resident pages not backed
# by a file, the page cache excluded) of a process tree and the CPU time of
# its root, from outside it, and prints one JSON object. This is the NFR-1 /
# NFR-3 method of spike S4, written to be reused as is by the nightly NFR-1
# gate on the real binary: POSIX sh, /proc and awk only.
#
#   sh rssanon.sh PID SECONDS [INTERVAL]
#
# Every INTERVAL seconds (default 1) for SECONDS seconds, RssAnon is read
# from /proc/P/status for PID and every live descendant (sandbox children
# count under NFR-1) and summed. CPU is utime + stime + cutime + cstime of
# PID (its own time and that of the children it has reaped) from
# /proc/PID/stat at the first and the last sample, over the wall time
# between them (/proc/uptime), as a percentage of one core. Median and peak
# are over every sample.
#
# Exit status: 0 measured; 1 the peak exceeds RSSANON_LIMIT_KIB (the gate);
# 2 PID is gone before the end; 64 usage error (missing or non-numeric
# arguments, SECONDS shorter than INTERVAL). With RSSANON_SERIES set to a
# path, the samples in time order (KiB, one per line) are copied there.
set -eu

usage() {
  echo "usage: sh rssanon.sh PID SECONDS [INTERVAL], SECONDS >= INTERVAL > 0: $1" >&2
  exit 64
}

[ $# -ge 2 ] || usage "missing arguments"
pid=$1
seconds=$2
interval=${3:-1}
case "$pid" in '' | *[!0-9]*) usage "PID is not a number" ;; esac
awk -v s="$seconds" -v i="$interval" 'BEGIN {
  if (s !~ /^[0-9]+(\.[0-9]+)?$/ || i !~ /^[0-9]+(\.[0-9]+)?$/) exit 1
  exit !(i > 0 && s >= i)
}' || usage "SECONDS=$seconds INTERVAL=$interval"
ticks_per_second=$(getconf CLK_TCK)
samples=$(mktemp)
trap 'rm -f "$samples"' EXIT

gone() {
  echo "rssanon.sh: process $pid $1" >&2
  exit 2
}

# PID and its live descendants, from the parent field of every
# /proc/P/stat (the command name may hold spaces, so fields are counted
# after its ")").
tree_pids() {
  cat /proc/[0-9]*/stat 2>/dev/null | awk -v root="$pid" '
    { child = $1; sub(/^.*\) /, ""); parent[child] = $2 }
    END {
      member[root] = 1
      grown = 1
      while (grown) {
        grown = 0
        for (p in parent) if (!(p in member) && (parent[p] in member)) { member[p] = 1; grown = 1 }
      }
      for (p in member) print p
    }'
}

# Prints "KIB PROCESSES" for the tree, or nothing when PID is gone.
tree_rss_anon_kib() {
  [ -r "/proc/$pid/status" ] || return 0
  for member in $(tree_pids); do
    awk '$1 == "RssAnon:" { print $2 }' "/proc/$member/status" 2>/dev/null || true
  done | awk 'NF { kib += $1; processes++ } END { if (processes) print kib, processes }'
}

cpu_ticks() {
  sed 's/^.*) //' "/proc/$pid/stat" 2>/dev/null | awk '{ print $12 + $13 + $14 + $15 }'
}

uptime_seconds() {
  awk '{ print $1 }' /proc/uptime
}

count=$(awk -v s="$seconds" -v i="$interval" 'BEGIN { print int(s / i) }')
start_ticks=$(cpu_ticks)
[ -n "$start_ticks" ] || gone "does not exist"
start_uptime=$(uptime_seconds)
most_processes=0
n=0
while [ "$n" -lt "$count" ]; do
  sample=$(tree_rss_anon_kib)
  [ -n "$sample" ] || gone "ended after $n samples"
  set -- $sample
  echo "$1" >> "$samples"
  [ "$2" -le "$most_processes" ] || most_processes=$2
  n=$((n + 1))
  if [ "$n" -lt "$count" ]; then
    sleep "$interval"
  fi
done
end_ticks=$(cpu_ticks)
[ -n "$end_ticks" ] || gone "ended before the final CPU read"
end_uptime=$(uptime_seconds)
if [ -n "${RSSANON_SERIES:-}" ]; then
  cp "$samples" "$RSSANON_SERIES"
fi

sort -n "$samples" | awk \
  -v pid="$pid" -v interval="$interval" -v hz="$ticks_per_second" -v processes="$most_processes" \
  -v t0="$start_ticks" -v t1="$end_ticks" -v u0="$start_uptime" -v u1="$end_uptime" \
  -v limit="${RSSANON_LIMIT_KIB:-}" '
  { v[NR] = $1; sum += $1 }
  END {
    n = NR
    median = (n % 2) ? v[(n + 1) / 2] : (v[n / 2] + v[n / 2 + 1]) / 2
    wall = u1 - u0
    cpu_seconds = (t1 - t0) / hz
    percent = (wall > 0) ? 100 * cpu_seconds / wall : 0
    printf "{\n"
    printf "  \"method\": \"RssAnon summed over PID and its live descendants from /proc/P/status every %s s; CPU from utime + stime + cutime + cstime of PID in /proc/PID/stat over /proc/uptime wall time\",\n", interval
    printf "  \"pid\": %d,\n", pid
    printf "  \"processes_max\": %d,\n", processes
    printf "  \"samples\": %d,\n", n
    printf "  \"wall_seconds\": %.2f,\n", wall
    printf "  \"rss_anon_median_kib\": %d,\n", median
    printf "  \"rss_anon_peak_kib\": %d,\n", v[n]
    printf "  \"rss_anon_min_kib\": %d,\n", v[1]
    printf "  \"rss_anon_mean_kib\": %.1f,\n", sum / n
    printf "  \"rss_anon_median_mib\": %.2f,\n", median / 1024
    printf "  \"rss_anon_peak_mib\": %.2f,\n", v[n] / 1024
    printf "  \"cpu_seconds\": %.2f,\n", cpu_seconds
    printf "  \"cpu_percent_of_one_core\": %.3f,\n", percent
    if (limit != "") {
      printf "  \"limit_kib\": %d,\n", limit
      printf "  \"within_limit\": %s\n", (v[n] <= limit) ? "true" : "false"
    } else {
      printf "  \"limit_kib\": null\n"
    }
    printf "}\n"
    if (limit != "" && v[n] > limit) exit 1
  }'
