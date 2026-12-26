#!/usr/bin/env bash
# Negative controls for the actual filters used on shared and dedicated runners.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -B crates/fray-netlab/test_handover.py
report=$(jq -nc '
  {fresh_updates:540,p99_age_us:12000,longest_gap_us:30000,over_100ms_us:0} as $age |
  {sent:9600, min_peer_delivered:600} as $dir |
  {clients:16,disconnected:0,lossy_send_queue_bytes:3072,seconds:10,
   down_hz:60,up_hz:60,down:$dir,up:$dir,
   mixed:{target:$age,other_clients:[range(15)|$age],reliable_chunks_received:0}} as $room |
  {bulk_bytes_per_second:98304,scenarios:[
    ($room+{label:"small-control"}),
    ($room*{label:"small-budgeted",mixed:{
      invalid_reliable_chunks:0,unexpected_reliable_chunks:0,reliable_chunks_planned:512,
      reliable_chunks_submitted:512,reliable_chunks_received:512,reliable_completion_us:5800000,
      reliable_min_submission_gap_us:10417,
      transfers:[range(4) | {client_index:.,chunks_received:128,invalid_chunks:0}]}})]}')
check_bulk() {
  jq -c "$1" <<<"$report" | jq -e --argjson max_delta_us "$2" -f .github/scripts/check-fray-bulk.jq
}
for bound in null 16667; do
  check_bulk . "$bound" >/dev/null
  for arm in 0 1; do
    for dir in up down; do
      field=".scenarios[$arm].$dir.sent"
      check_bulk "$field = 9408" "$bound" >/dev/null
      for value in 9407 8640 null '"9600"'; do
        if result=$(check_bulk "$field = $value" "$bound" 2>&1); then
          echo "Accepted invalid send count for $field at $bound" >&2
          exit 1
        fi
        [[ "$result" == *"planned gameplay"* ]] || { echo "$result" >&2; exit 1; }
      done
    done
  done
done

check_recovery() {
  jq -c '.step_down_bytes_per_second = 1250000 |
    .scenarios[] |= (.host_uplink.rate_bytes_per_s = 2500000 |
      .shaper.down.dropped_loss = 120 |
      .mixed += {window_start_us:2500000, window_end_us:10000000,
        blackout:{offline_us:3500000,restored_us:3650000,dropped_packets:112,
          clients:[range(16) | {
            last_before:{sequence:208,host_tick_us:3480000,client_poll_us:3490000},
            first_after:{sequence:219,host_tick_us:3650000,client_poll_us:(3660000 + . * 1000)}
          }]}}) | '"$1" <<<"$report" |
    jq -e --argjson require_recovery true --argjson max_delta_us null -f .github/scripts/check-fray-bulk.jq
}
check_recovery . | jq -e 'all(.control, .budgeted; .blackout_us == 150000 and
  .worst_recovery_us == 25000 and .worst_recipient_recovery_us == 13000 and
  .worst_other_recovery_us == 25000)' >/dev/null
for arm in 0 1; do
  for invalid in 'dropped_packets=0' 'restored_us=3649999' 'offline_us=3499999' \
      'clients[15]=null' 'clients[0].last_before=null' 'clients[0].first_after=null' \
      'clients[4].first_after.host_tick_us=3649999' 'clients[2].first_after.sequence=208' \
      'clients[5].first_after.sequence=220' 'clients[6].last_before.sequence=209' \
      'clients[1].first_after.client_poll_us=10000001' 'clients[3].first_after.client_poll_us=3649999' \
      'clients[10].last_before.client_poll_us=3500000' 'clients |= .[:15]'; do
    if result=$(check_recovery ".scenarios[$arm].mixed.blackout.$invalid" 2>&1); then
      echo "Accepted invalid recovery measurement $invalid" >&2
      exit 1
    fi
    [[ "$result" == *"blackout recovery"* ]] || { echo "$result" >&2; exit 1; }
  done
  for invalid in 'host_uplink.rate_bytes_per_s=1250001' 'mixed.target.fresh_updates=1' \
      'mixed.other_clients[6].fresh_updates="bad"' 'mixed.other_clients[1].fresh_updates=2.5'; do
    if check_recovery ".scenarios[$arm].$invalid" >/dev/null 2>&1; then
      echo "Accepted inconsistent recovery report $invalid" >&2
      exit 1
    fi
  done
done
if check_recovery 'del(.scenarios[].mixed.blackout)' 2>/dev/null; then
  echo "Accepted missing blackout measurements" >&2
  exit 1
fi

check_adaptive() {
  jq -c '.scenarios[1].label = "small-adaptive" |
    .scenarios[1].mixed += {adaptive_bulk:true,bulk_min_bytes_per_second:24576,
      bulk_last_bytes_per_second:98304,bulk_rate_changes:6} | '"$1" <<<"$report" |
    jq -e --argjson adaptive true --argjson max_delta_us null -f .github/scripts/check-fray-bulk.jq
}
check_adaptive . >/dev/null
for invalid in 'adaptive_bulk=false' 'bulk_min_bytes_per_second=null' 'bulk_last_bytes_per_second=98305' \
    'bulk_min_bytes_per_second=1' 'bulk_last_bytes_per_second=25000.1' 'bulk_rate_changes=0' \
    'bulk_rate_changes=512' 'reliable_min_submission_gap_us="0"' 'reliable_min_submission_gap_us=10415'; do
  if check_adaptive ".scenarios[1].mixed.$invalid" 2>/dev/null; then
    echo "Accepted invalid adaptive pacing evidence" >&2
    exit 1
  fi
done

for invalid in 0 null '"98304"' 98304.5; do
  if check_adaptive ".bulk_bytes_per_second=$invalid" >/dev/null 2>&1; then
    echo "Accepted invalid bulk ceiling" >&2
    exit 1
  fi
done

# A real control with a 240.645 ms gap still passes the relative p99 check.
# Preserve the historical verdict and exercise the stricter gameplay check.
trace=crates/fray-netlab/evidence/2026-12-10-cgnat-snapshot-timing.jsonl.gz
# Decode once and discard the packet traces the checker does not read.
pair=$(mktemp)
trap 'rm -f "$pair"' EXIT
gzip -dc "$trace" | jq -c 'select(.pair == 4) |
  del(.host.seats[].snapshot_submissions, .host.seats[].link.samples,
      .clients[].snapshot_arrivals, .clients[].link.samples)' >"$pair"
extract() {
  jq -c --arg arm "$1" 'select(.arm == $arm) | '"$2" "$pair"
}
check_wan() {
  jq -ne --arg family ipv4 --argjson require_continuity "$1" \
    --argjson require_input_continuity "${3:-false}" \
    --slurpfile control_host <(extract control ".host ${4:-}") \
    --slurpfile control_clients <(extract control '.clients[]') \
    --slurpfile bulk_host <(extract bulk ".host ${5:-}") \
    --slurpfile bulk_clients <(extract bulk ".clients[] $2") \
    -f .github/scripts/check-fray-wan.jq
}
check_wan false '' | jq -e '.freshness == "pass" and .control.longest_gap_us == 240645 and
    .control.seats_over_100ms_gap == 15 and .continuity == "gap-over-100ms"'
verdict=0
check_wan true '' 2>/dev/null || verdict=$?
test "$verdict" -eq 2
if result=$(check_wan false '| .path = "Relayed"' 2>&1); then
  echo "Accepted changed route mix" >&2
  exit 1
fi
[[ "$result" == *"route mix changed"* ]] || { echo "$result" >&2; exit 1; }
if check_wan false '| .path = ["Lan"]' >/dev/null 2>&1; then
  echo "Accepted a non-string route" >&2
  exit 1
fi

# Exercise host arrival gaps on both arms, independently of snapshot age.
healthy='| .seats[].input_continuity = {longest_gap_us:100000,gaps_over_100ms:0,trailing_gap_us:5000}'
stall="$healthy | .seats[2].input_continuity = {longest_gap_us:150000,gaps_over_100ms:1,trailing_gap_us:150000}"
check_wan false '' true "$healthy" "$healthy" | jq -e '.input_continuity == "pass"'
check_wan false '' false "$healthy" "$stall" | jq -e '
  .input_continuity == "gap-over-100ms" and .bulk.seats_over_100ms_input_gap == 1 and
  .bulk.seats_ending_in_input_gap == 1 and .bulk.paths[0].longest_input_gap_us == 150000'
for problem in "$stall" "$healthy | del(.seats[7].input_continuity)"; do
  for arm in control bulk; do
    a=$healthy
    b=$healthy
    if [[ $arm == control ]]; then a=$problem; else b=$problem; fi
    verdict=0
    check_wan false '' true "$a" "$b" 2>/dev/null || verdict=$?
    test "$verdict" -eq 2
  done
done
for invalid in 'longest_gap_us=1 | .seats[0].input_continuity.trailing_gap_us=1' 'trailing_gap_us=0'; do
  if check_wan false '' true "$healthy" "$healthy | .seats[0].input_continuity.$invalid" >/dev/null 2>&1; then
    echo "Accepted impossible input timing" >&2
    exit 1
  fi
done
for bad in 'null' '"5000"' '100001' '-10'; do
  if check_wan false '' true "$healthy" "$healthy | .seats[0].input_continuity.longest_gap_us=$bad" >/dev/null 2>&1; then
    echo "Accepted malformed input gap" >&2
    exit 1
  fi
done
