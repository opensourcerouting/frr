// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra southbound (data plane) interface.
 *
 * Copyright (C) 2018-2026 Network Device Education Foundation, Inc. ("NetDEF")
 *                         Rafael Zalamena
 */

#ifndef ZEBRA_SOUTHBOUND_H
#define ZEBRA_SOUTHBOUND_H

#include <sys/types.h>

#include <stdbool.h>
#include <stddef.h>

#include "lib/ns.h"

#ifdef __cplusplus
extern "C" {
#endif

struct nlmsghdr;
struct nlsock;
struct zebra_dplane_ctx;
struct zebra_dplane_info;
struct zebra_ns;

/*
 * zebra talks to the operating system with netlink sockets by default, the
 * southbound module (`zebra_southbound`) replaces them with a single stream
 * connection to a vendor data plane (a netlink proxy): netlink messages are
 * written to it as is, and it sends back every netlink message (answers and
 * notifications).
 *
 * When a southbound is in use:
 *  - all the namespace netlink sockets (`netlink_cmd`, `netlink_dplane_in`
 *    and `netlink_dplane_out`) share the connection descriptor, which never
 *    changes (the southbound keeps it on reconnections, so the copies held
 *    by the data plane contexts stay valid). `netlink_dplane_out` is the one
 *    registered (`kernel_netlink_nlsock_lookup`);
 *  - the zebra main pthread reads the connection, the data plane pthread
 *    doesn't (no incoming reads, no netconf requests);
 *  - next hop objects are not used;
 *  - the routes learned from the data plane carry the administrative
 *    distance in the metric most significant byte (like the kernel routes)
 *    and their protocol tells their type; next hops added with
 *    `NLM_F_APPEND` are merged into the existing route (and removed with
 *    `NLM_F_APPEND` deletes);
 *  - static routes belong to the data plane: they are not removed when
 *    their client disconnects;
 *  - connected routes are installed with the `RTPROT_CONNECTED` protocol
 *    and route deletes carry the whole route.
 */

/** Netlink filter function callback type (see `netlink_parse_filter_t`). */
typedef int (*zebra_sb_filter_cb)(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg);

/* zebra southbound handlers. */
struct zebra_sb_cbs {
	/*
	 * (MANDATORY)
	 * Connect the namespace to the data plane and set its netlink
	 * sockets (see above). Called instead of opening the netlink sockets.
	 */
	void (*init)(struct zebra_ns *zns);

	/*
	 * (MANDATORY)
	 * Stop reading the namespace data plane connection, close it when
	 * `complete` (zebra shutdown: the data plane pthread is done).
	 */
	void (*terminate)(struct zebra_ns *zns, bool complete);

	/*
	 * (MANDATORY)
	 * Send a request (`netlink_request`): its answer is read with the
	 * next `parse_info` of the pthread. Requests the data plane doesn't
	 * support may be skipped (`parse_info` then returns no answer).
	 */
	int (*request)(struct nlsock *nl, void *msg);

	/*
	 * (MANDATORY)
	 * Read the answer of the pthread requests (`netlink_parse_info`),
	 * handing the other messages (notifications) to zebra.
	 */
	int (*parse_info)(zebra_sb_filter_cb filter, const struct nlsock *nl, bool startup,
			  void *arg, int *nl_err);

	/*
	 * (MANDATORY)
	 * Send a message and read its answer (`netlink_talk_info`).
	 */
	int (*talk_info)(zebra_sb_filter_cb filter, struct nlmsghdr *nlmsg,
			 const struct zebra_dplane_info *dp_info, bool startup, void *arg,
			 int *nl_err);

	/*
	 * (MANDATORY)
	 * Send a batch of data plane context messages: the answers are
	 * handled as notifications (the contexts have no status).
	 */
	ssize_t (*send_msg)(struct nlsock *nl, void *buf, size_t buflen);

	/*
	 * (OPTIONAL)
	 * Tells whether the data plane context is not for the data plane
	 * (e.g. it learns the routes from FPM): it is then reported as done.
	 */
	bool (*skip_ctx)(const struct zebra_dplane_ctx *ctx);
};

/*
 * The southbound in use: none (netlink sockets) by default, a module may
 * set it from its `init` (`zebra_sb_check` checks it before the namespaces
 * are enabled). It must not change afterwards.
 */
extern struct zebra_sb_cbs zebra_southbound;

/** Checks the southbound has the mandatory handlers (aborts otherwise). */
extern void zebra_sb_check(void);

/** Tells whether a southbound replaces the netlink sockets. */
static inline bool zebra_sb_enabled(void)
{
	return zebra_southbound.init != NULL;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_SOUTHBOUND_H */
