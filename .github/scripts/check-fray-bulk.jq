def worst_age:
  [.target, .other_clients[]] |
  if length == 16 and all(.[]; .fresh_updates > 0 and .p99_age_us != null)
  then map(.p99_age_us) | max
  else error("missing freshness measurements")
  end;

(.scenarios | map(select(.label == "small-control")) | first) as $control |
(.scenarios | map(select(.label == "small-budgeted")) | first) as $budgeted |
if .bulk_bytes_per_second == null or
   any($control, $budgeted;
       .clients != 16 or .disconnected != 0 or .lossy_send_queue_bytes != 3072) or
   $control.mixed.reliable_chunks_received != 0 or
   ($budgeted.mixed |
    .invalid_reliable_chunks != 0 or .unexpected_reliable_chunks != 0 or
    .reliable_chunks_planned != 512 or .reliable_chunks_submitted != 512 or
    .reliable_chunks_received != 512 or .reliable_completion_us == null or
    [.transfers[].client_index] != [0, 1, 2, 3] or
    any(.transfers[]; .chunks_received != 128 or .invalid_chunks != 0))
then error("incomplete room or incorrect ordered transfers")
elif $max_delta_us != null and
     any($control, $budgeted;
         (.clients * .seconds * 0.98) as $minimum |
         .down.sent < ($minimum * .down_hz) or .up.sent < ($minimum * .up_hz))
then error("control or treatment sent fewer than 98% of the planned gameplay updates")
else
  .bulk_bytes_per_second as $rate |
  if $budgeted.mixed.reliable_min_submission_gap_us < (1024000000 / $rate | floor)
  then error("the room exceeded its configured submission rate")
  else
    ($control.mixed | worst_age) as $control_age |
    ($budgeted.mixed | worst_age) as $budgeted_age |
    ($budgeted_age - $control_age) as $delta |
    if $max_delta_us != null and $delta > $max_delta_us
    then error("worst-player p99 age increased by \($delta) µs")
    else {
      control_p99_us: $control_age,
      budgeted_p99_us: $budgeted_age,
      delta_us: $delta,
      completion_us: $budgeted.mixed.reliable_completion_us
    }
    end
  end
end
