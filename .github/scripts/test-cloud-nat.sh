#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! -x "$1" || ! -f "$1" ]]; then
    echo "Usage: sudo bash test-cloud-nat.sh /absolute/path/to/kononexus_sdk_host" >&2
    exit 2
fi
sdk=$(realpath -- "$1")
prefix="knx-nat-$$-$RANDOM"
inside="$prefix-inside"
router="$prefix-router"
outside="$prefix-outside"
owned=()
cleanup() {
    local ns pid
    for ns in "${owned[@]}"; do
        while read -r pid; do
            if [[ -n "$pid" ]]; then kill -KILL "$pid" 2>/dev/null || true; fi
        done < <(ip netns pids "$ns")
        ip netns del "$ns"
    done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for ns in "$inside" "$router" "$outside"; do
    ip netns add "$ns"
    owned+=("$ns")
    ip -n "$ns" link set lo up
done

# Both ends of each veth are created inside the lab. The runner has no interface in it.
ip -n "$inside" link add eth0 type veth peer name lan0 netns "$router"
ip -n "$outside" link add eth0 type veth peer name wan0 netns "$router"
interface() {
    ip -n "$1" addr add "$3/30" dev "$2"
    ip -n "$1" link set "$2" up
}
inside_ip=10.187.1.2
inside_gateway=10.187.1.1
outside_ip=10.187.2.2
translated_ip=10.187.2.1
port=47000
interface "$inside" eth0 "$inside_ip"
interface "$router" lan0 "$inside_gateway"
interface "$router" wan0 "$translated_ip"
interface "$outside" eth0 "$outside_ip"
ip -n "$inside" route add "$outside_ip/32" via "$inside_gateway"
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$router" iptables -w -t nat -A POSTROUTING -o wan0 -s "$inside_ip" \
    -d "$outside_ip" -p udp --dport "$port" -j SNAT --to-source "$translated_ip"

# The outside SDK may receive only translated traffic on its UDP port.
outside_rules() { ip netns exec "$outside" iptables -w "$@"; }
outside_rules -A INPUT -i eth0 -p udp -s "$translated_ip" -d "$outside_ip" --dport "$port" -j ACCEPT
outside_rules -A INPUT -i eth0 -p udp --dport "$port" -j DROP

python3 - "$sdk" "$inside" "$outside" "$inside_ip:$port" "$outside_ip:$port" <<'PY'
import asyncio
import base64
import json
import os
import re
import sys
import tempfile
import uuid

sdk, inside_ns, outside_ns, inside_addr, outside_addr = sys.argv[1:]


class Host:
    def __init__(self, name):
        self.name = name
        self.pending = []
        self.process = None

    async def start(self, namespace, address, directory):
        pipe = asyncio.subprocess.PIPE
        self.process = await asyncio.create_subprocess_exec(
            "ip", "netns", "exec", namespace, sdk, "--bind", address,
            "--identity", self.name + ".identity", "--routing-cache", self.name + ".json",
            cwd=directory, stdin=pipe, stdout=pipe, stderr=pipe)
        line = (await self.process.stderr.readline()).decode().strip()
        ready = re.fullmatch(r"KONONEXUS_SDK_HOST_READY node_id=(knp1[0-9a-f]{40}) local_addr=(\S+)", line)
        if not ready or ready[2] != address:
            raise RuntimeError(f"{self.name} startup failed: {line}")
        self.node_id = ready[1]

    async def take(self, predicate, description):
        async def read():
            for index, record in enumerate(self.pending):
                if predicate(record):
                    return self.pending.pop(index)
            while True:
                line = await self.process.stdout.readline()
                if not line:
                    raise RuntimeError(f"{self.name} closed stdout while waiting for {description}")
                record = json.loads(line)
                if predicate(record):
                    return record
                self.pending.append(record)

        try:
            return await asyncio.wait_for(read(), 30)
        except asyncio.TimeoutError as error:
            raise RuntimeError(f"{self.name} timed out waiting for {description}") from error

    async def request(self, command, expected):
        request_id = uuid.uuid4().hex
        envelope = dict(domain="kononexus/sdk-bridge", version=1, request_id=request_id, command=command)
        self.process.stdin.write((json.dumps(envelope) + "\n").encode())
        await self.process.stdin.drain()
        reply = await self.take(lambda m: m.get("request_id") == request_id, command["type"])
        if reply["result"]["status"] != expected:
            raise RuntimeError(f"{self.name} {command['type']} failed: {reply['result']}")
        return reply["result"]

    async def close(self):
        if self.process is None:
            return
        self.process.stdin.close()
        try:
            code = await asyncio.wait_for(self.process.wait(), 5)
        except asyncio.TimeoutError:
            self.process.kill()
            await self.process.wait()
            raise RuntimeError(f"{self.name} did not stop on EOF")
        if code != 0:
            raise RuntimeError(f"{self.name} exited with status {code}")


async def exchange(sender, receiver, size):
    payload = os.urandom(size)
    encoded = base64.b64encode(payload).decode("ascii")
    result = await sender.request(dict(type="send", peer_node_id=receiver.node_id, data_base64=encoded), "sent")
    message_id = result["message_id"]
    if type(message_id) is not int or not (0 <= message_id < 2**64):
        raise RuntimeError("SDK returned an invalid message ID")

    async def event(host, peer, kind):
        def matches(record):
            data = record.get("event", {})
            return data.get("type") == kind and data.get("peer_node_id") == peer.node_id and data.get("message_id") == message_id
        return (await host.take(matches, kind))["event"]

    incoming, _ = await asyncio.gather(event(receiver, sender, "message"), event(sender, receiver, "delivered"))
    if base64.b64decode(incoming["data_base64"], validate=True) != payload:
        raise RuntimeError(f"{receiver.name} received a different payload")
    print(f"{sender.name} -> {receiver.name}: {size} bytes matched, sender received delivery confirmation", flush=True)


async def exercise(directory):
    inside, outside = Host("inside"), Host("outside")
    try:
        await asyncio.wait_for(outside.start(outside_ns, outside_addr, directory), 10)
        await asyncio.wait_for(inside.start(inside_ns, inside_addr, directory), 10)
        if inside.node_id == outside.node_id:
            raise RuntimeError("SDK hosts unexpectedly share an identity")
        # Only the inside host is given the outside endpoint. The return path must be learned.
        await inside.request(dict(type="connect", peer_node_id=outside.node_id, endpoints=[outside_addr]), "connected")
        await exchange(inside, outside, 1024)
        await exchange(outside, inside, 8192)
    finally:
        await asyncio.gather(inside.close(), outside.close())


with tempfile.TemporaryDirectory(prefix="kononexus-nat-") as directory:
    asyncio.run(asyncio.wait_for(exercise(directory), 110))
PY

read -r translated rejected < <(outside_rules -nvxL INPUT | awk '
    $3 == "ACCEPT" { translated = $1 }
    $3 == "DROP"   { rejected = $1 }
    END { print translated + 0, rejected + 0 }')
if (( translated == 0 || rejected != 0 )); then
    echo "Unexpected outside UDP counts: translated=$translated rejected=$rejected" >&2
    exit 1
fi
echo "CLOUD_NAT_DIAGNOSTIC=PASS translated_udp_packets=$translated rejected_udp_packets=$rejected"
