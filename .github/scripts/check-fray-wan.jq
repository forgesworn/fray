def host_report($reports):
  [$reports[] | select(has("seats"))] |
  if length == 1 then first else error("expected one WAN host report") end;

def delivered($received; $sent; $offered):
  ($received | type == "number") and ($sent | type == "number") and
  $received <= $sent and ($received * 100 >= ([$sent, $offered] | max) * 98);

def anchor_ok:
  (.group | type == "string" and length > 0) and
  (.lower_us | type == "number") and (.upper_us | type == "number") and
  .lower_us <= .upper_us;

# A group shares one client monotonic clock across both arms. Rebase elapsed
# timestamps to the host and client monotonic clocks. Their unknown offset
# cancels within the group, with one drift allowance over the whole pair.
def anchored_age($host; $client):
  $host.clock_anchor as $h | $client.clock_anchor as $c |
  if ($h | anchor_ok) and ($c | anchor_ok) and $client.freshness.age_upper.p99_age_us > 0 then
    ($client.freshness.age_upper.p99_age_us + $client.freshness.clock_offset.lower_us) as $elapsed |
    {anchor: $c, lower: ($elapsed + $c.lower_us - $h.upper_us),
     upper: ($elapsed + $c.upper_us - $h.lower_us)}
  else null end;

def clock_span($anchors):
  ($anchors | map(.upper_us) | max) - ($anchors | map(.lower_us) | min);

def paired_delta($control; $bulk; $control_age; $bulk_age):
  $control.clock_anchor as $a | $bulk.clock_anchor as $b |
  if ($a | anchor_ok | not) or ($b | anchor_ok | not) or $a.group != $b.group or
     any($control_age[], $bulk_age[]; . == null) or
     ([$control_age[].anchor.group] | sort) != ([$bulk_age[].anchor.group] | sort)
  then null
  else
    [$control_age[].anchor.group] | unique |
    map(. as $group |
        [$control_age[] | select(.anchor.group == $group)] as $ca |
        [$bulk_age[] | select(.anchor.group == $group)] as $ba |
        ([clock_span([$a, $b]), clock_span([$ca[].anchor, $ba[].anchor])] | max) as $span |
        (if $a.upper_us < $b.lower_us then
           ([$ca[].anchor.upper_us] | max) < ([$ba[].anchor.lower_us] | min)
         elif $b.upper_us < $a.lower_us then
           ([$ba[].anchor.upper_us] | max) < ([$ca[].anchor.lower_us] | min)
         else false end) as $ordered |
        if ($ordered | not) or $span > 120000000 then null else
          # Allow 200 ppm combined rate error, through the last receive drain.
          ((($span + (($control.seconds + 3) * 1000000)) / 5000 | ceil) + 2) as $slack |
          {lower: (($ba | map(.lower) | max) - ($ca | map(.upper) | max) - $slack),
           upper: (($ba | map(.upper) | max) - ($ca | map(.lower) | max) + $slack)}
        end) |
    if any(.[]; . == null) then null else
      # The worst group can differ between arms. Every group's increase must
      # be bounded for its difference to bound the increase of the maxima.
      {lower: (map(.lower) | min), upper: (map(.upper) | max)}
    end
  end;

# Legacy reports have no host arrival gaps. They can reproduce a snapshot
# verdict but cannot establish that player input stayed responsive.
def input_gaps($duration):
  if (has("input_continuity") | not) then null
  else .input_continuity |
    if type != "object" or
       any(.longest_gap_us, .gaps_over_100ms, .trailing_gap_us;
           type != "number" or . < 0 or . != floor) or
       # Even if every 60 Hz update since warm-up arrived in this window,
       # the intervals (including the last one) must cover its duration.
       .longest_gap_us * (((($duration + 1000000) / 16666) | floor) + 2) < $duration or
       .longest_gap_us > $duration or .trailing_gap_us == 0 or
       .trailing_gap_us > .longest_gap_us or
       (.longest_gap_us > 100000) != (.gaps_over_100ms > 0) or
       .gaps_over_100ms * 100001 > $duration
    then error("invalid input continuity measurements")
    else . end
  end;

def arm($host; $clients; $family; $loaded):
  ($host.offered_updates_per_seat) as $offered |
  (if $loaded then 4 else 0 end) as $recipients |
  if $host.clients != 16 or $host.joined_seats != 16 or ($host.seats | length) != 16 or
     ($clients | length) != 16 or
     ([$host.seats[].client_id] | unique | length) != 16 or
     ([$clients[].client_id] | sort) != ([$host.seats[].client_id] | sort) or
     $host.seconds < 5 or $host.seconds > 45 or
     $offered != ((($host.seconds * 1000000 | floor) * 60 / 1000000) | ceil)
  then error("expected matching reports from the host and all 16 seats at 60 Hz")
  elif $host.transfer_clients != $recipients or
       ($host.seats | map(select(.transfer_recipient == true)) | length) != $recipients or
       $host.reliable_chunks_submitted != (128 * $recipients) or
       $host.pace_interval_us != null or
       (if $loaded then
          ($host.bulk_bytes_per_second | type) != "number" or $host.bulk_bytes_per_second <= 0 or
          ($host.transfer_start_host_us // 0) < 2000000 or
          ($host.reliable_min_submission_gap_us // 0) < (1024000000 / $host.bulk_bytes_per_second | floor)
        else $host.bulk_bytes_per_second != null or $host.transfer_start_host_us != null end)
  then error("expected four room-budgeted transfers in treatment and none in control")
  else
    INDEX($clients[]; .client_id) as $by_id |
    [$host.seats[] | . as $seat | $by_id[$seat.client_id] as $client |
      (if $seat.transfer_recipient then 128 else 0 end) as $chunks |
      if ($client | has("path")) and (($client.path | type) != "string" or
          (["Lan", "Direct", "Relayed"] | index($client.path)) == null)
      then error("unexpected gameplay path")
      elif $seat.left_during_window != false or $client.disconnected != false or
         $client.seconds != $host.seconds or $client.bulk_bytes_per_second != $host.bulk_bytes_per_second or
         any($seat, $client; .link.udp_address_family != $family)
      then error("changed workload, disconnected seat or unexpected UDP family for \($seat.client_id)")
      elif delivered($client.snapshots_received_in_window; $seat.snapshots_sent; $offered) | not
      then error("seat \($seat.client_id) received \($client.snapshots_received_in_window) of \($offered) offered snapshots (\($seat.snapshots_sent) handed to Fray)")
      elif delivered($seat.inputs_received; $client.inputs_sent_in_window; $offered) | not
      then error("host received \($seat.inputs_received) of \($offered) offered inputs from \($seat.client_id) (\($client.inputs_sent_in_window) handed to Fray)")
      elif $client.reliable_chunks_received != $chunks or $client.invalid_reliable_chunks != 0 or
           (if $chunks == 0 then $client.transfer_complete_client_us != null
            else ($client.transfer_complete_client_us // 0) <= 0 or
                 $client.transfer_complete_client_us > (1000000 + ($host.seconds * 1000000 | floor)) end)
      then error("incomplete, out-of-order or misdirected transfer for \($seat.client_id)")
      else
        $client.freshness as $fresh |
        if ($fresh.age_upper.longest_gap_us | type != "number" or . < 0) or
           $fresh.age_upper.longest_gap_us != $fresh.age_lower.longest_gap_us or
           any($fresh.age_lower, $fresh.age_upper; (.p99_age_us | type) != "number" or .fresh_updates <= 0) or
           $fresh.age_lower.p99_age_us > $fresh.age_upper.p99_age_us or
           ($fresh.clock_offset.lower_us | type) != "number" or ($fresh.clock_offset.upper_us | type) != "number" or
           $fresh.clock_offset.lower_us > $fresh.clock_offset.upper_us
        then error("missing freshness bounds for \($seat.client_id)")
        else {
          lower_us: $fresh.age_lower.p99_age_us,
          upper_us: $fresh.age_upper.p99_age_us,
          gap_us: $fresh.age_upper.longest_gap_us,
          arrivals: ($seat | input_gaps(($host.seconds * 1000000 | floor))),
          path: ($client.path // "unrecorded"),
          snapshots: $client.snapshots_received_in_window,
          inputs: $seat.inputs_received,
          paired_age: anchored_age($host; $client),
          completion: (if $chunks == 0 then null else
            ($client.transfer_complete_client_us - $host.transfer_start_host_us) as $elapsed |
            {lower_us: ($elapsed - $fresh.clock_offset.upper_us),
             upper_us: ($elapsed - $fresh.clock_offset.lower_us)} end)
        }
        end
      end] |
    {worst_p99_age_us: {lower: (map(.lower_us) | max), upper: (map(.upper_us) | max)},
     minimum_snapshots_received: (map(.snapshots) | min), minimum_inputs_received: (map(.inputs) | min),
     longest_gap_us: (map(.gap_us) | max),
     input_seats_measured: (map(select(.arrivals != null)) | length),
     longest_input_gap_us: (map(.arrivals.longest_gap_us) | max),
     seats_over_100ms_input_gap: (map(select(.arrivals.longest_gap_us > 100000)) | length),
     seats_ending_in_input_gap: (map(select(.arrivals.trailing_gap_us > 100000)) | length),
     seats_over_100ms_gap: (map(select(.gap_us > 100000)) | length),
     paths: (group_by(.path) | map({path: .[0].path, seats: length,
             longest_gap_us: (map(.gap_us) | max),
             longest_input_gap_us: (map(.arrivals.longest_gap_us) | max),
             worst_p99_age_us: {lower: (map(.lower_us) | max), upper: (map(.upper_us) | max)}})),
     paired_ages: map(.paired_age),
     last_transfer_us: (map(.completion | select(. != null)) |
       if length == 0 then null else {lower: (map(.lower_us) | max), upper: (map(.upper_us) | max)} end)}
  end;

host_report($control_host) as $control |
host_report($bulk_host) as $bulk |
if ($family != "ipv4" and $family != "ipv6") or $control.seconds != $bulk.seconds
then error("set the UDP family and use the same measurement duration in both arms")
else
  arm($control; $control_clients; $family; false) as $baseline |
  arm($bulk; $bulk_clients; $family; true) as $treatment |
  if ($baseline.paths | map([.path, .seats])) != ($treatment.paths | map([.path, .seats]))
  then error("gameplay route mix changed between arms") else . end |
  paired_delta($control; $bulk; $baseline.paired_ages; $treatment.paired_ages) as $paired |
  {lower: ($treatment.worst_p99_age_us.lower - $baseline.worst_p99_age_us.upper),
   upper: ($treatment.worst_p99_age_us.upper - $baseline.worst_p99_age_us.lower)} as $absolute |
  (if $paired == null then $absolute else
     {lower: ([$absolute.lower, $paired.lower] | max), upper: ([$absolute.upper, $paired.upper] | min)}
   end) as $bounds |
  if $bounds.lower > $bounds.upper then error("paired and absolute freshness bounds disagree") else
  {family: $family, offered_updates_per_seat: $control.offered_updates_per_seat,
   control: ($baseline | del(.paired_ages)), bulk: ($treatment | del(.paired_ages)),
   p99_increase_us: $bounds, paired_clock_p99_increase_us: $paired,
   input_continuity: (if any($baseline, $treatment; .input_seats_measured != 16)
                      then "unrecorded"
                      elif any($baseline, $treatment; .longest_input_gap_us > 100000)
                      then "gap-over-100ms" else "pass" end),
   continuity: (if [$baseline.longest_gap_us, $treatment.longest_gap_us] | max > 100000
                then "gap-over-100ms" else "pass" end),
   freshness: (if $bounds.upper <= 16667 then "pass" elif $bounds.lower > 16667 then "fail" else "inconclusive" end)} |
  if .freshness != "pass" then halt_error(1)
  elif $ARGS.named.require_continuity == true and .continuity != "pass" then halt_error(2)
  elif $ARGS.named.require_input_continuity == true and .input_continuity != "pass" then halt_error(2)
  else . end
  end
end
