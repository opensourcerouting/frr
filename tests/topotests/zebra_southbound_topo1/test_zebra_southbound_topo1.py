#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_southbound_topo1.py
#
# Copyright (c) 2026 by Network Device Education Foundation, Inc. ("NetDEF")
#

"""
test_zebra_southbound_topo1.py: zebra southbound module (`zebra_southbound`)
with the `pysbd` (lib/pysbd) netlink proxy as the data plane.

         10.0.13.0/24            10.0.23.0/24
  +----+              +----+                 +----+
  | r1 |--------------| r3 |-----------------| r2 |
  +----+              +----+                 +----+
  10.254.0.1          10.254.0.3             10.254.0.2

 - r1 runs in development mode (`read-write:`): zebra programs the data plane
   (addresses and routes) through the netlink proxy.
 - r2 runs in production mode: the data plane is read only for zebra, it
   owns the addresses and gets the routes over FPM (`pysbd -I` installs
   them).
 - r3 runs a regular zebra.

Both r1 and r2 zebra learn the interfaces, addresses and routes (including
the next hops appended with NLM_F_APPEND) from the data plane, and r1 zebra
survives a data plane restart.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.pysbd.helper import Pysbd
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.staticd]

#: Data plane arguments: the netlink proxy, and for r2 the FPM routes.
PYSBD_ARGS = {
    "r1": ["-X"],
    "r2": ["-X", "-f", "ipv4:127.0.0.1", "-I"],
}

#: zebra arguments: data plane connection and mode.
ZEBRA_ARGS = {
    "r1": "-M southbound:read-write:ipv4c:127.0.0.1",
    "r2": "-M southbound:ipv4c:127.0.0.1 -M dplane_fpm_nl",
}

pysbd = {}


def build_topo(tgen):
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)

    # r1-eth0 <-> r3-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    # r2-eth0 <-> r3-eth1
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # In production mode the data plane owns the addresses (don't let the
    # test framework remove them).
    r2 = tgen.gears["r2"]
    r2.net.skip_remove_ips = True
    r2.cmd("ip address add 10.254.0.2/32 dev lo")
    r2.cmd("ip address add 10.0.23.2/24 dev r2-eth0")

    # zebra waits for the data plane to start.
    for rname, args in PYSBD_ARGS.items():
        pysbd[rname] = Pysbd(tgen.gears[rname], args)
        pysbd[rname].start()
        # pysbd (root) created the router log directory: let the daemons
        # write their logs there too.
        tgen.gears[rname].cmd("chown frr:frr {}".format(tgen.gears[rname].gearlogdir))

    for rname, router in tgen.routers().items():
        zebra = ("zebra", ZEBRA_ARGS[rname]) if rname in ZEBRA_ARGS else "zebra"
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=[zebra, "mgmtd", "staticd"],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()

    for sbd in pysbd.values():
        sbd.stop()


def proxy_clients(rname):
    "Amount of clients connected to the `pysbd` netlink proxy."
    connections = pysbd[rname].show("connections")
    return connections.get("netlinkProxy", {}).get("clients", 0)


def expect_proxy_clients(rname, clients):
    test_func = functools.partial(proxy_clients, rname)
    _, result = topotest.run_and_expect(test_func, clients, count=60, wait=1)
    assert result == clients, "{}: {} netlink proxy clients, want {}".format(
        rname, result, clients
    )


def expect_json(router, command, expected, count=60):
    test_func = functools.partial(topotest.router_json_cmp, router, command, expected)
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=1)
    assert result is None, "{}: unexpected '{}' output: {}".format(
        router.name, command, result
    )


def kernel_addresses(router, ifname):
    "Kernel IPv4 addresses of an interface (as 'address/length')."
    output = json.loads(router.cmd("ip -j -4 address show dev {}".format(ifname)))
    return sorted(
        "{}/{}".format(info["local"], info["prefixlen"])
        for link in output
        for info in link.get("addr_info", [])
    )


def kernel_route(router, prefix):
    "Kernel route gateways (empty list when there is no route)."
    output = json.loads(router.cmd("ip -j -4 route show {}".format(prefix)))
    gateways = []
    for route in output:
        if "gateway" in route:
            gateways.append(route["gateway"])
        for nexthop in route.get("nexthops", []):
            gateways.append(nexthop["gateway"])
    return sorted(gateways) if output else None


def expect_kernel_route(router, prefix, gateways):
    test_func = functools.partial(kernel_route, router, prefix)
    _, result = topotest.run_and_expect(test_func, gateways, count=60, wait=1)
    assert result == gateways, "{}: kernel route {} via {}, want {}".format(
        router.name, prefix, result, gateways
    )


def static_route(gateway):
    return [
        {
            "protocol": "static",
            "selected": True,
            "installed": True,
            "nexthops": [{"ip": gateway, "active": True}],
        }
    ]


def kernel_learned_route(gateways):
    return [
        {
            "protocol": "kernel",
            "selected": True,
            "nexthops": [{"ip": gateway} for gateway in gateways],
        }
    ]


def test_dataplane_connection():
    "zebra replaces netlink with the data plane connection."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in PYSBD_ARGS:
        expect_proxy_clients(rname, 1)

    pysbd["r2"].wait_connected("fpm")


def test_interfaces():
    "zebra learns the interfaces and addresses from the data plane."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expect_json(
        tgen.gears["r1"],
        "show interface r1-eth0 json",
        {
            "r1-eth0": {
                "operationalStatus": "up",
                "ipAddresses": [{"address": "10.0.13.1/24"}],
            }
        },
    )

    # r2 addresses only exist in the data plane.
    expect_json(
        tgen.gears["r2"],
        "show interface r2-eth0 json",
        {
            "r2-eth0": {
                "operationalStatus": "up",
                "ipAddresses": [{"address": "10.0.23.2/24"}],
            }
        },
    )
    expect_json(
        tgen.gears["r2"],
        "show ip route 10.0.23.0/24 json",
        {"10.0.23.0/24": [{"protocol": "connected", "selected": True}]},
    )


def test_development_mode():
    "Development mode: zebra programs the data plane."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _addresses():
        return kernel_addresses(r1, "r1-eth0")

    _, result = topotest.run_and_expect(_addresses, ["10.0.13.1/24"], count=30, wait=1)
    assert result == ["10.0.13.1/24"], "r1-eth0 addresses: {}".format(result)

    for prefix in ["10.254.0.2/32", "10.254.0.3/32"]:
        expect_json(
            r1,
            "show ip route {} json".format(prefix),
            {prefix: static_route("10.0.13.3")},
        )
        expect_kernel_route(r1, prefix, ["10.0.13.3"])


def test_production_mode():
    "Production mode: zebra only reads the data plane, routes go over FPM."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    for prefix in ["10.254.0.1/32", "10.254.0.3/32"]:
        expect_json(
            r2,
            "show ip route {} json".format(prefix),
            {prefix: static_route("10.0.23.3")},
        )
        # pysbd installs the FPM routes.
        expect_kernel_route(r2, prefix, ["10.0.23.3"])

    # zebra must not change the data plane addresses: the configured
    # address never reaches it (so it is never confirmed back either).
    expect_json(
        r2,
        "show interface lo json",
        {"lo": {"ipAddresses": [{"address": "10.254.0.2/32"}]}},
    )
    output = r2.vtysh_cmd("show interface lo")
    assert "10.254.0.20/32" not in output, "r2 lo: {}".format(output)
    addresses = kernel_addresses(r2, "lo")
    assert "10.254.0.20/32" not in addresses, "r2 lo addresses: {}".format(addresses)


def test_forwarding():
    "Traffic flows through the routes installed by both modes."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _ping():
        output = r1.cmd("ping -c 1 -w 1 -I 10.254.0.1 10.254.0.2")
        return " 0% packet loss" in output

    _, result = topotest.run_and_expect(_ping, True, count=30, wait=1)
    assert result, "r1 can't reach r2 loopback"


def test_kernel_routes():
    "zebra learns the data plane routes (and appended next hops)."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.cmd("ip route add 172.16.1.0/24 via 10.0.13.3")
    expect_json(
        r1,
        "show ip route 172.16.1.0/24 json",
        {"172.16.1.0/24": kernel_learned_route(["10.0.13.3"])},
    )

    r2.cmd("ip route add 172.16.2.0/24 via 10.0.23.3")
    expect_json(
        r2,
        "show ip route 172.16.2.0/24 json",
        {"172.16.2.0/24": kernel_learned_route(["10.0.23.3"])},
    )

    # Appended next hops (NLM_F_APPEND) are merged into the route.
    r1.cmd("ip route add 172.16.3.0/24 via 10.0.13.3")
    r1.cmd("ip route append 172.16.3.0/24 via 10.0.13.4")
    expect_json(
        r1,
        "show ip route 172.16.3.0/24 json",
        {"172.16.3.0/24": kernel_learned_route(["10.0.13.3", "10.0.13.4"])},
    )

    # Route removal.
    r1.cmd("ip route del 172.16.1.0/24 via 10.0.13.3")
    expect_json(r1, "show ip route 172.16.1.0/24 json", {})


def test_dataplane_restart():
    "zebra reconnects to the data plane after it restarts."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    pysbd["r1"].stop()
    pysbd["r1"] = Pysbd(r1, PYSBD_ARGS["r1"], logname="pysbd-restart.log")
    pysbd["r1"].start()
    expect_proxy_clients("r1", 1)

    # zebra is still around and kept its state.
    expect_json(
        r1,
        "show ip route 10.254.0.3/32 json",
        {"10.254.0.3/32": static_route("10.0.13.3")},
    )

    # Notifications flow again.
    r1.cmd("ip route add 172.16.4.0/24 via 10.0.13.3")
    expect_json(
        r1,
        "show ip route 172.16.4.0/24 json",
        {"172.16.4.0/24": kernel_learned_route(["10.0.13.3"])},
    )

    # And so does the data plane programming.
    r1.vtysh_cmd("configure terminal\nip route 10.254.0.30/32 10.0.13.3")
    expect_kernel_route(r1, "10.254.0.30/32", ["10.0.13.3"])


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
