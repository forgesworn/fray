# Timing limits are optional on a shared runner. Exercising the full load is not.
def sent_enough:
  .seconds as $s |
  .clients as $n |
  all(.up.sent, .down.sent; type == "number" and . >= 0 and floor == .) and
  ($s | type == "number" and . > 0) and .down_hz == 60 and .up_hz == 60 and
  (.down.sent >= $n * $s * 60 * 0.98) and (.up.sent >= $n * $s * 60 * 0.98);

def freshness:
  [.target, .other_clients[]] |
  if length == 16 and all(.[]; .fresh_updates > 0 and
     all(.p99_age_us, .longest_gap_us, .over_100ms_us; type == "number" and . >= 0))
  then {age: (map(.p99_age_us) | max),
        longest_gap_us: (map(.longest_gap_us) | max),
        worst_time_over_100ms_us: (map(.over_100ms_us) | max)}
  else error("missing freshness measurements")
  end;

(.scenarios | map(select(.label == "small-control")) | first) as $control |
(.scenarios | map(select(.label == "small-budgeted")) | first) as $budgeted |
if .bulk_bytes_per_second == null or $control.seconds != $budgeted.seconds or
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
elif any($control, $budgeted; sent_enough | not)
then error("control or treatment sent fewer than 98% of the planned gameplay updates")
else
  .bulk_bytes_per_second as $rate |
  if $budgeted.mixed.reliable_min_submission_gap_us < (1024000000 / $rate | floor)
  then error("the room exceeded its configured submission rate")
  else
    ($control.mixed | freshness) as $base |
    ($budgeted.mixed | freshness) as $bulk |
    ($bulk.age - $base.age) as $delta |
    if $max_delta_us != null and $delta > $max_delta_us
    then error("worst-player p99 age increased by \($delta) µs")
    else {
      control_p99_us: $base.age,
      control: ($base | del(.age)),
      budgeted: ($bulk | del(.age)),
      budgeted_p99_us: $bulk.age,
      delta_us: $delta,
      completion_us: $budgeted.mixed.reliable_completion_us
    }
    end
  end
end
