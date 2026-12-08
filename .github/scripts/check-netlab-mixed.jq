[.scenarios[].label] == [
  "default-control", "default-burst", "default-paced",
  "small-control", "small-burst", "small-paced"
] and
all(.scenarios[];
  .mixed as $mixed |
  (.label | split("-") | last) as $workload |
  (if $workload == "control" then 0 else 128 end) as $chunks |
  .clients == 16 and .disconnected == 0 and
  ($mixed.other_clients | length) == 15 and
  all($mixed.target, $mixed.other_clients[]; .fresh_updates > 0) and
  $mixed.invalid_reliable_chunks == 0 and $mixed.unexpected_reliable_chunks == 0 and
  $mixed.reliable_chunks_planned == ($chunks * $recipients) and
  $mixed.reliable_chunks_submitted == ($chunks * $recipients) and
  $mixed.reliable_chunks_received == ($chunks * $recipients) and
  [$mixed.transfers[].client_index] == [range($recipients)] and
  all($mixed.transfers[];
    .chunks_received == $chunks and .invalid_chunks == 0 and
    (if $chunks == 0 then .completion_us == null else .completion_us > 0 end)) and
  $mixed.reliable_completion_us == ([$mixed.transfers[].completion_us] | max) and
  (if $chunks == 0 then $mixed.burst_sent_at_us == null else $mixed.burst_sent_at_us > 0 end) and
  (if $host_kbit > 0 then
    .host_uplink.rate_bytes_per_s == ($host_kbit * 125) and
    .shaper.host_uplink.admitted_ip_bytes > 0
  else
    .host_uplink == null and .shaper.host_uplink == null
  end) and
  (if $workload == "paced" then
    $mixed.reliable_pace_interval_us == $pace_us and
    $mixed.reliable_min_submission_gap_us >= $pace_us and
    $mixed.reliable_submission_span_us >= (127 * $pace_us)
  else
    $mixed.reliable_pace_interval_us == null and $mixed.reliable_min_submission_gap_us == null
  end))
