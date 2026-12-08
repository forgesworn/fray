def require($condition; $message):
  if $condition then . else error($message) end;

def check_traffic($scenario; $clients; $seconds; $delivery_floor):
  # The workload is 60 updates per second per peer in each direction.
  # Allow missed send deadlines on the shared runner and count the additional
  # delivery allowance when comparing the least-served peer to the workload.
  ($seconds * 60 * 0.98) as $offered_floor
  | ($clients * $offered_floor | ceil) as $minimum_sent
  | ($offered_floor * $delivery_floor | ceil) as $minimum_peer
  | ["up", "down"][] as $direction
  | ($scenario + " " + $direction) as $label
  | .[$direction]
  | require(.sent >= $minimum_sent;
      "\($label) sent \(.sent) updates, expected at least \($minimum_sent)")
  | require(.delivered_share >= $delivery_floor;
      "\($label) delivered \(.delivered_share) of sent updates, expected at least \($delivery_floor)")
  | require(.min_peer_delivered >= $minimum_peer;
      "\($label) worst peer received \(.min_peer_delivered) updates, expected at least \($minimum_peer)")
  | "\($label) sent \(.sent), delivered \(.delivered), worst peer received \(.min_peer_delivered)";

def check_workload($scenario; $seconds):
  require(.seconds == $seconds and .up_hz == 60 and .down_hz == 60;
    "\($scenario) must run at 60 Hz each way for \($seconds) seconds");

def check_loopback:
  require([.scenarios[].id] == ["P0", "P0-wait"]; "expected P0 and P0-wait")
  | .scenarios[]
  | .id as $scenario
  | .report
  | check_workload($scenario; 30)
  | require(.rooms == 1 and .clients == 1 and .disconnected == 0;
      "\($scenario) must have one connected client throughout")
  | check_traffic($scenario; 1; 30; 0.99);

def check_wifi($family):
  ("Wi-Fi " + $family) as $scenario
  | check_workload($scenario; 60)
  | require(.label == "wifi" and .rooms == 2 and .clients == 16 and .disconnected == 0;
      "\($scenario) must have two rooms with 16 clients connected throughout")
  | require((.host_links | length) == .clients and (.client_links | length) == .clients
      and all(.host_links[], .client_links[]; .udp_address_family == $family);
      "\($scenario) must report \($family) for all host and client links")
  | check_traffic($scenario; 16; 60; 0.98);

def check_capacity:
  check_workload("capacity"; 30)
  | require([.rows[].clients] == [8, 16]; "expected 8- and 16-client capacity rows")
  | .rows[]
  | .clients as $clients
  | "capacity \($clients) clients" as $scenario
  | require(.error == null and .loop_mode == "wait" and .all_joined
      and .joined == $clients and .host_peers == $clients and .disconnected == 0;
      "\($scenario) must run without errors and keep every client connected")
  | check_traffic($scenario; $clients; 30; 0.99);

require(all($loopback, $wifi4, $wifi6, $capacity; length == 1);
  "expected one report in each Netlab report file")
| ($loopback[0] | check_loopback),
  ($wifi4[0] | check_wifi("ipv4")),
  ($wifi6[0] | check_wifi("ipv6")),
  ($capacity[0] | check_capacity)
