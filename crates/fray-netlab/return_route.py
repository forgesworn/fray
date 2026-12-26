"""Exercise a single WAN connection over two isolated Linux interfaces."""

import argparse
import contextlib
import ipaddress
import json
from pathlib import Path
import secrets
import selectors
import subprocess
import sys
import time

from handover import check, require

SECONDS = 30
# Only the short-lived helper can configure client interfaces. Neither
# probe has any capabilities, access to Docker or a route to the internet.
HELPER = "alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"  # Alpine 3
RUNTIME = "python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"  # 3.12 slim


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=30).strip()


def endpoint(stack, prefix, network, binary):
    docker("run", "--rm", "-d", "--name", prefix, "--network", network,
           "--cap-drop=ALL", "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp",
           "--mount", f"type=bind,src={binary},dst=/probe,readonly",
           RUNTIME, "sleep", "180")
    stack.callback(docker, "rm", "-f", prefix)
    info = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", prefix))
    return info[network]["IPAddress"]


def links(stack, client, subnet, local, sources):
    # Only two endpoints use this private bridge. Give the client two
    # distinct MACs and source addresses. Remove its original IPv4 route.
    helper = client + "-net"
    docker("run", "--rm", "-d", "--name", helper, "--network", "container:" + client,
           "--cap-drop=ALL", "--cap-add=NET_ADMIN", "--read-only", HELPER, "sleep", "180")
    stack.callback(docker, "rm", "-f", helper)
    docker("exec", helper, "sh", "-ec", """
        ip addr del "$1/$4" dev eth0
        for dev in leg0 leg1; do
            ip link add link eth0 name "$dev" type macvlan mode bridge
        done
        ip addr add "$2/32" dev leg0
        ip addr add "$3/32" dev leg1
    """, "links", local, *sources, str(subnet.prefixlen))


def route(client, target, sources, index):
    # A cached source or fallback route must not carry a leg.
    docker("exec", client + "-net", "sh", "-ec", """
        ip link set dev "$4" down
        ip link set dev "$2" up
        ip route replace "$1/32" dev "$2" src "$3"
        ip -4 route get "$1" | grep -F "dev $2 " | grep -F "src $3"
    """, "route", target, f"leg{index}", sources[index], f"leg{1-index}")


def stamp(client):
    return int(docker("exec", client, "python", "-c",
                      "import time; print(time.monotonic_ns() // 1000)"))


def run(binary):
    prefix = "fray-route-" + secrets.token_hex(6)
    host, client = prefix + "-host", prefix + "-client"
    with contextlib.ExitStack() as stack:
        docker("network", "create", "--internal", prefix)
        stack.callback(docker, "network", "rm", prefix)
        cidr = docker("network", "inspect", "--format", "{{(index .IPAM.Config 0).Subnet}}", prefix)
        subnet = ipaddress.IPv4Network(cidr)
        require(subnet.num_addresses >= 16, "not enough isolated addresses")
        target = endpoint(stack, host, prefix, binary)
        local = endpoint(stack, client, prefix, binary)
        sources = [str(subnet[-3]), str(subnet[-4])]
        require(target not in sources and local not in sources, "interface address collision")
        links(stack, client, subnet, local, sources)
        route(client, target, sources, 0)
        common = ["--seconds", str(SECONDS), "--clock-group", "lab"]
        server = subprocess.Popen(
            ["docker", "exec", host, "/probe", "wan-host", "--clients", "1", *common],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stack.callback(server.wait, timeout=10)
        stack.callback(server.kill)
        with selectors.DefaultSelector() as ready:
            ready.register(server.stderr, selectors.EVENT_READ)
            require(ready.select(15), "host did not start")
            room = json.loads(server.stderr.readline())
        # Feed the short-lived token through stdin. Never log the raw reports.
        probe = subprocess.Popen(
            ["docker", "exec", "-i", client, "sh", "-ec",
             'read -r token; exec /probe wan-probe --token "$token" "$@"',
             "probe", "--addr", f"{target}:{room['port']}", *common],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stack.callback(probe.wait, timeout=10)
        stack.callback(probe.kill)
        probe.stdin.write(room["token"] + "\n")
        probe.stdin.flush()
        marks = {"group": "lab"}
        for key, index in [("out", 1), ("back", 0)]:
            time.sleep(6)
            before = stamp(client)
            route(client, target, sources, index)
            marks[key] = [before, stamp(client)]
        client_report, _ = probe.communicate(timeout=SECONDS + 15)
        host_report, _ = server.communicate(timeout=20)
        require(probe.returncode == server.returncode == 0,
                f"probe exited {probe.returncode}, host exited {server.returncode}")
        return check(json.loads(host_report), json.loads(client_report), marks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="native Linux fray-netlab executable")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.binary.resolve(strict=True)), indent=2))
    except (KeyError, ValueError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"return route failed: {error}")
