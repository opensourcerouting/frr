// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra southbound (vendor data plane) module.
 *
 * Copyright (C) 2018-2026 Network Device Education Foundation, Inc. ("NetDEF")
 *                         Rafael Zalamena
 */

#include <zebra.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <netinet/tcp.h>

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>

#include <linux/rtnetlink.h>

#include "lib/frr_pthread.h"
#include "lib/lib_errors.h"
#include "lib/libfrr.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/module.h"
#include "lib/network.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_southbound.h"

/*
 * The southbound replaces the zebra netlink sockets with a single stream
 * connection to a vendor data plane (a netlink proxy), see
 * `zebra_southbound.h`.
 *
 * The connection is used by the zebra main pthread and the data plane
 * pthread: every operation (including a request and its answer) is
 * serialized with a lock.
 */

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_SB, "zebra southbound");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_SB_BUF, "zebra southbound buffers");

/** Default data plane (netlink proxy) port. */
#define ZEBRA_SB_DEFAULT_PORT 2630

/** Seconds to wait for an answer from the data plane. */
#define ZEBRA_SB_ANSWER_TIMEOUT 10

/** Milliseconds to wait between connection attempts. */
#define ZEBRA_SB_RETRY_INTERVAL 5000

/** Maximum amount of reads done per read event (avoid starving others). */
#define ZEBRA_SB_READ_MAX 16

/** Maximum amount of requests waiting for the answer parsing. */
#define ZEBRA_SB_PENDING_MAX 8

/** Module arguments prefix selecting the read-write (development) mode. */
#define ZEBRA_SB_READ_WRITE "read-write:"

/** Southbound interaction modes. */
enum zebra_sb_mode {
	/*
	 * Southbound is mostly read only: GET messages only.
	 *
	 * In production environment there is an exterior program that
	 * handles addresses and routes, only FPM information is used. This
	 * is used to reduce the amount of messages sent to southbound to a
	 * minimum (basically only GET messages).
	 */
	ZSB_PRODUCTION = 0,
	/*
	 * Southbound is read-write like regular Linux.
	 *
	 * This is used in development environment to keep FRR controlling
	 * all aspects of the southbound.
	 */
	ZSB_DEVELOPMENT = 1,
};

/** Netlink message buffer. */
struct nlbuf {
	/** Buffer data size. */
	size_t nb_datasiz;
	/** Amount of data already sent. */
	size_t nb_dataoff;
	/** Netlink message(s). */
	uint8_t nb_data[];
};

/** Namespace data plane connection. */
struct zebra_sb_conn {
	/** Connection descriptor (never changes, see `zebra_sb_reconnect`). */
	int sock;
	/** Name for logs. */
	char name[64];

	/** Namespace. */
	struct zebra_ns *zns;
	/** Registered netlink socket (`netlink_dplane_out`). */
	struct nlsock *nl;

	/** Last used sequence number. */
	uint32_t seq;

	/** Input buffer. */
	struct stream *ibuf;
	/** Output buffers (`struct nlbuf`). */
	struct list *obufs;

	/** Read ready event. */
	struct event *t_read;
};

/** Answer being waited for. */
struct zebra_sb_answer {
	/** Answer messages handler. */
	zebra_sb_filter_cb filter;
	bool startup;
	void *arg;
	int *nl_err;

	/** Sequence numbers range of the requests. */
	uint32_t seq_first;
	uint32_t seq_last;

	/** Filter return value. */
	int ret;
	/** Whether the answer of the last request was received. */
	bool found;
};

/** Module global state. */
static struct zebra_sb_ctx {
	/** Data plane address. */
	struct network_address address;
	/** Interaction mode. */
	enum zebra_sb_mode mode;

	/** Namespaces connections (`struct zebra_sb_conn`). */
	struct list *conns;

	/** Connection lock (recursive, see above). */
	pthread_mutex_t mtx;

	/** zebra main pthread (the one allowed to answer vty aliveness checks). */
	pthread_t main_pthread;
} ctx;

/*
 * Requests are only sent when their answer is going to be parsed, so the
 * request and its answer are handled with the lock held.
 */
static _Thread_local struct nlbuf *pending[ZEBRA_SB_PENDING_MAX];
static _Thread_local size_t pending_count;

/* zebra/main.c zserv_priv struct. */
extern struct zebra_privs_t zserv_privs;

static void zebra_sb_poll_read(struct zebra_sb_conn *conn);


/*
 * Buffers.
 */
static struct nlbuf *zebra_sb_buf_new(const void *data, size_t dlen)
{
	struct nlbuf *nb;

	nb = XMALLOC(MTYPE_ZEBRA_SB_BUF, sizeof(*nb) + dlen);
	memcpy(nb->nb_data, data, dlen);
	nb->nb_datasiz = dlen;
	nb->nb_dataoff = 0;

	return nb;
}

static void zebra_sb_buf_del(void *arg)
{
	struct nlbuf *nb = arg;

	XFREE(MTYPE_ZEBRA_SB_BUF, nb);
}

/** Look up the connection of a netlink socket descriptor. */
static struct zebra_sb_conn *zebra_sb_conn_lookup(int sock)
{
	struct zebra_sb_conn *conn;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(ctx.conns, node, conn))
		if (conn->sock == sock)
			return conn;

	return NULL;
}

/** Next request sequence number (zero is never used). */
static uint32_t zebra_sb_next_seq(struct zebra_sb_conn *conn)
{
	if (++conn->seq == 0)
		conn->seq = 1;

	return conn->seq;
}


/*
 * Connection.
 */

/** Wait before attempting to connect again. */
static void zebra_sb_retry_wait(void)
{
	/*
	 * The main pthread can't make progress while the data plane is gone,
	 * keep answering the aliveness checks so `watchfrr` doesn't consider
	 * zebra as hanged.
	 */
	if (pthread_equal(pthread_self(), ctx.main_pthread))
		vtysh_aliveness_poll(ZEBRA_SB_RETRY_INTERVAL);
	else
		sleep(ZEBRA_SB_RETRY_INTERVAL / 1000);
}

static void zebra_sb_socket_set_rcvbuf(int sock)
{
	int value;
	int initial_value;
	socklen_t value_len;
	int rv;

	initial_value = value = 0;
	value_len = sizeof(int);
	rv = getsockopt(sock, SOL_SOCKET, SO_RCVBUF, &value, &value_len);
	if (rv == -1)
		flog_err_sys(EC_LIB_SOCKET,
			     "%s: failed to detect southbound receive buffer size: %s", __func__,
			     safe_strerror(errno));
	else
		initial_value = value;

	value = (int)rcvbufsize;
	rv = setsockopt(sock, SOL_SOCKET, SO_RCVBUFFORCE, &value, value_len);
	/* Setting receive buffer force failed, lets try normal set. */
	if (rv == -1)
		rv = setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &value, value_len);
	if (rv == -1)
		flog_err_sys(EC_LIB_SOCKET, "%s: failed to set southbound receive buffer size: %s",
			     __func__, safe_strerror(errno));

	value = 0;
	value_len = sizeof(int);
	rv = getsockopt(sock, SOL_SOCKET, SO_RCVBUF, &value, &value_len);
	if (rv == -1)
		flog_err_sys(EC_LIB_SOCKET,
			     "%s: failed to detect final southbound receive buffer size: %s",
			     __func__, safe_strerror(errno));

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: southbound receive buffer changed from %d to %d", __func__,
			   initial_value, value);
}

/** Connect to the data plane (blocks until connected). */
static int zebra_sb_socket(void)
{
	const struct sockaddr *sa = (const struct sockaddr *)&ctx.address.address;
	socklen_t salen = (socklen_t)ctx.address.address_size;
	int sd = -1;
	int on = 1;
	int errno_copy;
	int rv;

	while (true) {
		switch (sa->sa_family) {
		case AF_INET:
			zlog_debug("%s: connecting to %pI4:%d", __func__,
				   &((const struct sockaddr_in *)sa)->sin_addr,
				   ntohs(((const struct sockaddr_in *)sa)->sin_port));
			break;
		case AF_INET6:
			zlog_debug("%s: connecting to %pI6:%d", __func__,
				   &((const struct sockaddr_in6 *)sa)->sin6_addr,
				   ntohs(((const struct sockaddr_in6 *)sa)->sin6_port));
			break;
		case AF_UNIX:
			zlog_debug("%s: connecting to %s", __func__,
				   ((const struct sockaddr_un *)sa)->sun_path);
			break;
		}

		frr_with_privs (&zserv_privs) {
			sd = socket(sa->sa_family, SOCK_STREAM, 0);
			if (sd == -1) {
				flog_err_sys(EC_LIB_SOCKET,
					     "%s: failure to create southbound socket: %s",
					     __func__, safe_strerror(errno));
				exit(1);
			}

			rv = connect(sd, sa, salen);
			errno_copy = errno;
		}
		if (rv == 0)
			break;

		zlog_err("%s: failure to connect to data plane: (%d) %s", __func__, errno_copy,
			 safe_strerror(errno_copy));
		close(sd);
		if (errno_copy != ECONNREFUSED && errno_copy != ECONNRESET &&
		    errno_copy != ECONNABORTED && errno_copy != ENOENT)
			exit(1);

		/* Wait a bit to avoid log message flooding. */
		zebra_sb_retry_wait();
	}

	zlog_info("%s: connected to data plane", __func__);

	if (fcntl(sd, F_SETFL, O_NONBLOCK) == -1)
		flog_err_sys(EC_LIB_SOCKET, "%s: fcntl(O_NONBLOCK): %s", __func__,
			     safe_strerror(errno));

	frr_with_privs (&zserv_privs) {
		zebra_sb_socket_set_rcvbuf(sd);
	}

	/*
	 * Don't use Nagle algorithm to delay TCP messages, we always write
	 * the whole thing in a single write.
	 */
	if (sa->sa_family != AF_UNIX &&
	    setsockopt(sd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) == -1)
		flog_err_sys(EC_LIB_SOCKET, "%s: setsockopt(TCP_NODELAY): %s", __func__,
			     safe_strerror(errno));

	return sd;
}

/**
 * Connect again to the data plane using the same descriptor number, so
 * all its copies (data plane contexts, event loops and netlink socket
 * registry) remain valid.
 */
static void zebra_sb_reconnect(struct zebra_sb_conn *conn)
{
	struct nlbuf *nb;
	int sd;

	zlog_warn("%s: data plane connection lost, reconnecting", conn->name);

	sd = zebra_sb_socket();
	while (dup2(sd, conn->sock) == -1) {
		if (errno == EINTR || errno == EBUSY)
			continue;

		flog_err_sys(EC_LIB_SOCKET, "%s: dup2: %s", __func__, safe_strerror(errno));
		exit(1);
	}
	close(sd);

	/* Reset input buffer, otherwise we'll parse mixed messages. */
	stream_reset(conn->ibuf);

	/* Send again the whole partially sent message. */
	nb = listnode_head(conn->obufs);
	if (nb != NULL)
		nb->nb_dataoff = 0;
}

/**
 * Wait for the connection to be ready.
 *
 * \returns `0` on timeout, `-1` on failure otherwise a positive value.
 */
static int zebra_sb_wait(const struct zebra_sb_conn *conn, short events, int timeout)
{
	struct pollfd pf = {
		.fd = conn->sock,
		.events = events,
	};
	int rv;

	do {
		rv = poll(&pf, 1, timeout);
	} while (rv == -1 && errno == EINTR);
	if (rv == -1)
		flog_err_sys(EC_LIB_SOCKET, "%s: poll: %s", __func__, safe_strerror(errno));

	return rv;
}


/*
 * Input.
 */

/** Whether the sequence number belongs to the answer being waited. */
static bool zebra_sb_is_answer(const struct zebra_sb_answer *answer, uint32_t seq)
{
	if (answer == NULL || seq == 0)
		return false;

	return seq >= answer->seq_first && seq <= answer->seq_last;
}

static void zebra_sb_process_msg(struct zebra_sb_conn *conn, struct nlmsghdr *nlmsg,
				 struct zebra_sb_answer *answer)
{
	bool is_answer = zebra_sb_is_answer(answer, nlmsg->nlmsg_seq);
	bool last = is_answer && nlmsg->nlmsg_seq == answer->seq_last;
	ns_id_t ns_id = conn->zns->ns_id;
	int nl_errno;
	int rv;

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %s type %s(%u), len=%d, seq=%u, pid=%u%s", __func__, conn->name,
			   nl_msg_type_to_str(nlmsg->nlmsg_type), nlmsg->nlmsg_type,
			   nlmsg->nlmsg_len, nlmsg->nlmsg_seq, nlmsg->nlmsg_pid,
			   is_answer ? " (answer)" : "");

	switch (nlmsg->nlmsg_type) {
	case NLMSG_NOOP:
		return;

	case NLMSG_DONE:
		if (last)
			answer->found = true;
		return;

	case NLMSG_ERROR:
		rv = netlink_parse_error(conn->nl, nlmsg, is_answer,
					 is_answer ? answer->startup : false, &nl_errno);
		if (!is_answer)
			return;

		if (last)
			answer->found = true;
		if (rv == -1) {
			answer->ret = -1;
			if (answer->nl_err && nl_errno)
				*answer->nl_err = -nl_errno;
		}
		return;

	default:
		break;
	}

	/*
	 * Notifications (or answers we no longer wait for): the data plane
	 * is a single connection so the data plane pthread handler already
	 * handles all messages we might get.
	 */
	if (!is_answer) {
		dplane_netlink_information_fetch(nlmsg, ns_id, false, NULL);
		return;
	}

	/* Single answers or the dump is still going on. */
	if (last && (nlmsg->nlmsg_flags & NLM_F_MULTI) == 0)
		answer->found = true;

	rv = answer->filter(nlmsg, ns_id, answer->startup, answer->arg);
	if (rv < 0) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: filter function error", conn->name);
		answer->ret = rv;
	}
}

/**
 * Process all complete messages in the input buffer.
 *
 * \returns `false` if the data stream is corrupted.
 */
static bool zebra_sb_process(struct zebra_sb_conn *conn, struct zebra_sb_answer *answer)
{
	struct nlmsghdr *nlmsg;
	size_t readable, mlen;

	while ((readable = STREAM_READABLE(conn->ibuf)) >= sizeof(*nlmsg)) {
		nlmsg = (struct nlmsghdr *)stream_pnt(conn->ibuf);
		if (nlmsg->nlmsg_len < sizeof(*nlmsg)) {
			flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR, "%s: invalid message length %u",
				 conn->name, nlmsg->nlmsg_len);
			return false;
		}

		/* Wait for the whole message. */
		if (nlmsg->nlmsg_len > readable)
			break;

		mlen = MIN(NLMSG_ALIGN(nlmsg->nlmsg_len), readable);

		if (IS_ZEBRA_DEBUG_KERNEL_MSGDUMP_RECV) {
			zlog_debug("%s: << netlink message dump [recv]", __func__);
#ifdef NETLINK_DEBUG
			nl_dump(conn->nl, nlmsg, nlmsg->nlmsg_len);
#else
			zlog_hexdump(nlmsg, nlmsg->nlmsg_len);
#endif /* NETLINK_DEBUG */
		}

		zebra_sb_process_msg(conn, nlmsg, answer);
		stream_forward_getp(conn->ibuf, mlen);
	}

	return true;
}

/**
 * Receive and process the available data plane messages.
 *
 * \returns `-1` if the connection was lost (and the data plane got
 *          reconnected), `0` if there is nothing to read, otherwise the
 *          amount of bytes read.
 */
static ssize_t zebra_sb_recv(struct zebra_sb_conn *conn, struct zebra_sb_answer *answer)
{
	ssize_t rlen;
	int errno_copy;

	/* Make space for more reads. */
	stream_pulldown(conn->ibuf);
	if (STREAM_WRITEABLE(conn->ibuf) == 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR, "%s: message bigger than input buffer",
			 conn->name);
		zebra_sb_reconnect(conn);
		return -1;
	}

	rlen = stream_read_try(conn->ibuf, conn->sock, STREAM_WRITEABLE(conn->ibuf));
	if (rlen == -2)
		return 0;
	if (rlen == -1) {
		errno_copy = errno;
		flog_err(EC_ZEBRA_RECVMSG_OVERRUN, "%s recv failure: %s", conn->name,
			 safe_strerror(errno_copy));

		/* Wait before retrying to connect. */
		if (errno_copy == ECONNRESET)
			zebra_sb_retry_wait();

		zebra_sb_reconnect(conn);
		return -1;
	}
	if (rlen == 0) {
		flog_err(EC_LIB_SOCKET, "%s recv: EOF", conn->name);
		zebra_sb_reconnect(conn);
		return -1;
	}

	if (!zebra_sb_process(conn, answer)) {
		zebra_sb_reconnect(conn);
		return -1;
	}

	return rlen;
}

/** Process all available notifications. */
static void zebra_sb_drain(struct zebra_sb_conn *conn)
{
	int reads;

	for (reads = 0; reads < ZEBRA_SB_READ_MAX; reads++)
		if (zebra_sb_recv(conn, NULL) <= 0)
			break;
}

/** Wait for the answer of the sent requests. */
static int zebra_sb_wait_answer(struct zebra_sb_conn *conn, struct zebra_sb_answer *answer)
{
	int timeouts = 0;
	int rv;

	while (!answer->found) {
		rv = zebra_sb_wait(conn, POLLIN, 1000);
		if (rv == -1)
			return -1;
		if (rv == 0) {
			if (++timeouts < ZEBRA_SB_ANSWER_TIMEOUT)
				continue;

			flog_err(EC_ZEBRA_UNEXPECTED_MESSAGE,
				 "%s: could not find netlink answer for %u", conn->name,
				 answer->seq_last);
			return -1;
		}

		timeouts = 0;

		/* Connection lost: the answer will never come. */
		if (zebra_sb_recv(conn, answer) == -1)
			return -1;
	}

	return answer->ret;
}

static void zebra_sb_read(struct event *event)
{
	struct zebra_sb_conn *conn = EVENT_ARG(event);

	frr_with_mutex (&ctx.mtx) {
		zebra_sb_drain(conn);
	}

	zebra_sb_poll_read(conn);
}

static void zebra_sb_poll_read(struct zebra_sb_conn *conn)
{
	event_add_read(zrouter.master, zebra_sb_read, conn, conn->sock, &conn->t_read);
}


/*
 * Output.
 */

/** Send all queued data (blocks until done, reconnects on failures). */
static void zebra_sb_flush(struct zebra_sb_conn *conn)
{
	struct nlbuf *nb;
	ssize_t wlen;

	while ((nb = listnode_head(conn->obufs)) != NULL) {
		wlen = send(conn->sock, nb->nb_data + nb->nb_dataoff,
			    nb->nb_datasiz - nb->nb_dataoff, MSG_DONTWAIT | MSG_NOSIGNAL);
		if (wlen == -1) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
				/* Wait to be ready to write. */
				zebra_sb_wait(conn, POLLOUT, 1000);
				continue;
			}

			flog_err(EC_ZEBRA_RECVMSG_OVERRUN, "%s send failure: %s", conn->name,
				 safe_strerror(errno));
			zebra_sb_reconnect(conn);
			continue;
		}

		nb->nb_dataoff += (size_t)wlen;
		if (nb->nb_dataoff < nb->nb_datasiz)
			continue;

		if (IS_ZEBRA_DEBUG_KERNEL_MSGDUMP_SEND) {
			zlog_debug("%s: >> netlink message dump [sent]", __func__);
#ifdef NETLINK_DEBUG
			nl_dump(conn->nl, nb->nb_data, nb->nb_datasiz);
#else
			zlog_hexdump(nb->nb_data, nb->nb_datasiz);
#endif /* NETLINK_DEBUG */
		}

		listnode_delete(conn->obufs, nb);
		zebra_sb_buf_del(nb);
	}
}

/**
 * Filter netlink requests based on their header type: only information
 * requests are sent to the data plane (the configuration ones go in the
 * batches, see `zebra_sb_skip_ctx`).
 */
static bool zebra_sb_skip_netlink(const struct nlmsghdr *nlmsg)
{
	switch (nlmsg->nlmsg_type) {
	case RTM_GETLINK:
	case RTM_GETADDR:
	case RTM_GETROUTE:
	case RTM_GETRULE:
	case RTM_GETNEIGH:
		return false;
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: skipping request type %s(%u)", __func__,
			   nl_msg_type_to_str(nlmsg->nlmsg_type), nlmsg->nlmsg_type);

	return true;
}


/*
 * Southbound handlers.
 */
static bool zebra_sb_skip_ctx(const struct zebra_dplane_ctx *dctx)
{
	return ctx.mode != ZSB_DEVELOPMENT;
}

static int zebra_sb_request(struct nlsock *nl, void *msg)
{
	struct nlmsghdr *nlmsg = msg;

	if (zebra_sb_skip_netlink(nlmsg))
		return 0;

	if (pending_count >= array_size(pending)) {
		flog_err(EC_LIB_DEVELOPMENT, "%s: too many requests without answer parsing",
			 nl->name);
		return -1;
	}

	/* Sent when the answer is parsed (see `zebra_sb_parse_info`). */
	pending[pending_count++] = zebra_sb_buf_new(nlmsg, nlmsg->nlmsg_len);
	return 0;
}

static int zebra_sb_parse_info(zebra_sb_filter_cb filter, const struct nlsock *nl, bool startup,
			       void *arg, int *nl_err)
{
	struct zebra_sb_answer answer = {
		.filter = filter,
		.startup = startup,
		.arg = arg,
		.nl_err = nl_err,
	};
	struct zebra_sb_conn *conn;
	struct nlmsghdr *nlmsg;
	size_t i;

	if (nl_err)
		*nl_err = 0;

	/* Nothing was requested (e.g. the request type is not supported). */
	if (pending_count == 0)
		return 0;

	frr_mutex_lock_autounlock(&ctx.mtx);

	conn = zebra_sb_conn_lookup(nl->sock);
	for (i = 0; i < pending_count; i++) {
		if (conn) {
			nlmsg = (struct nlmsghdr *)pending[i]->nb_data;
			nlmsg->nlmsg_pid = conn->nl->snl.nl_pid;
			nlmsg->nlmsg_seq = zebra_sb_next_seq(conn);
			if (i == 0)
				answer.seq_first = nlmsg->nlmsg_seq;
			answer.seq_last = nlmsg->nlmsg_seq;

			listnode_add(conn->obufs, pending[i]);
		} else
			zebra_sb_buf_del(pending[i]);

		pending[i] = NULL;
	}
	pending_count = 0;

	if (conn == NULL)
		return -1;

	zebra_sb_flush(conn);

	return zebra_sb_wait_answer(conn, &answer);
}

static int zebra_sb_talk_info(zebra_sb_filter_cb filter, struct nlmsghdr *nlmsg,
			      const struct zebra_dplane_info *dp_info, bool startup, void *arg,
			      int *nl_err)
{
	struct zebra_sb_answer answer = {
		.filter = filter,
		.startup = startup,
		.arg = arg,
		.nl_err = nl_err,
	};
	struct zebra_sb_conn *conn;

	if (nl_err)
		*nl_err = 0;

	if (zebra_sb_skip_netlink(nlmsg))
		return 0;

	frr_mutex_lock_autounlock(&ctx.mtx);

	conn = zebra_sb_conn_lookup(dp_info->sock);
	if (conn == NULL)
		return -1;

	nlmsg->nlmsg_pid = conn->nl->snl.nl_pid;
	nlmsg->nlmsg_seq = zebra_sb_next_seq(conn);
	answer.seq_first = answer.seq_last = nlmsg->nlmsg_seq;

	listnode_add(conn->obufs, zebra_sb_buf_new(nlmsg, nlmsg->nlmsg_len));
	zebra_sb_flush(conn);

	return zebra_sb_wait_answer(conn, &answer);
}

static ssize_t zebra_sb_send_msg(struct nlsock *nl, void *buf, size_t buflen)
{
	struct zebra_sb_conn *conn;
	struct nlmsghdr *nlmsg;
	size_t len = buflen;

	frr_mutex_lock_autounlock(&ctx.mtx);

	conn = zebra_sb_conn_lookup(nl->sock);
	if (conn == NULL)
		return -1;

	/*
	 * The batch answers are handled as notifications, give the messages
	 * unique sequence numbers so they never get mistaken for the answer
	 * of a request.
	 */
	for (nlmsg = buf; NLMSG_OK(nlmsg, len); nlmsg = NLMSG_NEXT(nlmsg, len)) {
		nlmsg->nlmsg_pid = conn->nl->snl.nl_pid;
		nlmsg->nlmsg_seq = zebra_sb_next_seq(conn);
	}

	listnode_add(conn->obufs, zebra_sb_buf_new(buf, buflen));
	zebra_sb_flush(conn);

	/* Handle the answers that are already available. */
	zebra_sb_drain(conn);

	return (ssize_t)buflen;
}

/** Make a namespace netlink socket use the data plane connection. */
static void zebra_sb_nlsock_share(struct zebra_sb_conn *conn, struct nlsock *nl, const char *name)
{
	snprintf(nl->name, sizeof(nl->name), "%s (NS %u)", name, conn->zns->ns_id);
	nl->sock = conn->sock;
	nl->proto = NETLINK_ROUTE;
	nl->snl.nl_family = AF_NETLINK;
	nl->snl.nl_pid = (uint32_t)getpid();
}

static void zebra_sb_ns_init(struct zebra_ns *zns)
{
	struct zebra_sb_conn *conn;

	conn = XCALLOC(MTYPE_ZEBRA_SB, sizeof(*conn));
	snprintf(conn->name, sizeof(conn->name), "southbound (NS %u)", zns->ns_id);
	conn->zns = zns;
	conn->ibuf = stream_new(16 * NL_PKT_BUF_SIZE);
	conn->obufs = list_new();
	conn->obufs->del = zebra_sb_buf_del;
	conn->sock = zebra_sb_socket();

	frr_with_mutex (&ctx.mtx) {
		listnode_add(ctx.conns, conn);
	}

	/* All netlink sockets use the data plane connection. */
	zebra_sb_nlsock_share(conn, &zns->netlink_cmd, "netlink-cmd");
	zebra_sb_nlsock_share(conn, &zns->netlink_dplane_in, "netlink-dp-in");
	zebra_sb_nlsock_share(conn, &zns->netlink_dplane_out, "netlink-dp");

	/* Batch buffer (see `netlink_batch_add_msg`). */
	conn->nl = &zns->netlink_dplane_out;
	conn->nl->buflen = NL_RCV_PKT_BUF_SIZE;
	conn->nl->buf = XMALLOC(MTYPE_ZEBRA_SB_BUF, conn->nl->buflen);
	kernel_netlink_nlsock_insert(conn->nl);

	/* Generic netlink is not supported. */
	zns->ge_netlink_cmd.sock = -1;

	zebra_sb_poll_read(conn);
}

static void zebra_sb_ns_terminate(struct zebra_ns *zns, bool complete)
{
	struct zebra_sb_conn *conn = zebra_sb_conn_lookup(zns->netlink_dplane_out.sock);

	if (conn == NULL)
		return;

	event_cancel(&conn->t_read);

	/*
	 * During zebra shutdown, we need to leave the data plane connection
	 * around until all work is done.
	 */
	if (!complete)
		return;

	frr_with_mutex (&ctx.mtx) {
		listnode_delete(ctx.conns, conn);

		kernel_netlink_nlsock_remove(conn->nl);
		XFREE(MTYPE_ZEBRA_SB_BUF, conn->nl->buf);
		conn->nl->buflen = 0;

		close(conn->sock);
		zns->netlink_cmd.sock = -1;
		zns->netlink_dplane_in.sock = -1;
		zns->netlink_dplane_out.sock = -1;

		stream_free(conn->ibuf);
		list_delete(&conn->obufs);
		XFREE(MTYPE_ZEBRA_SB, conn);
	}
}


/*
 * Module.
 */
static int zebra_sb_fini(void)
{
	list_delete(&ctx.conns);
	pthread_mutex_destroy(&ctx.mtx);
	return 0;
}

static int zebra_southbound_init(void)
{
	const char *address = THIS_MODULE->load_args;
	pthread_mutexattr_t attr;

	/* Refuse being loaded by name into another daemon. */
	if (strcmp(frr_protoname, "ZEBRA") != 0) {
		zlog_err("zebra southbound initialization: module is for zebra, not %s",
			 frr_protoname);
		return -1;
	}

	if (address == NULL) {
		zlog_err("zebra southbound initialization: missing data plane address");
		return -1;
	}

	if (strncmp(address, ZEBRA_SB_READ_WRITE, strlen(ZEBRA_SB_READ_WRITE)) == 0) {
		ctx.mode = ZSB_DEVELOPMENT;
		address += strlen(ZEBRA_SB_READ_WRITE);
	}

	if (!network_address_parse(address, &ctx.address, ZEBRA_SB_DEFAULT_PORT)) {
		zlog_err("zebra southbound initialization: %s", ctx.address.error);
		return -1;
	}

	/* We only connect to the data plane. */
	if (ctx.address.listen) {
		zlog_err(
			"zebra southbound initialization: listen mode is not supported (use `ipv4c`, `ipv6c` or `unixc`)");
		return -1;
	}

	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&ctx.mtx, &attr);
	pthread_mutexattr_destroy(&attr);

	ctx.conns = list_new();
	ctx.main_pthread = pthread_self();

	zebra_southbound = (struct zebra_sb_cbs){
		.init = zebra_sb_ns_init,
		.terminate = zebra_sb_ns_terminate,
		.request = zebra_sb_request,
		.parse_info = zebra_sb_parse_info,
		.talk_info = zebra_sb_talk_info,
		.send_msg = zebra_sb_send_msg,
		.skip_ctx = zebra_sb_skip_ctx,
	};

	hook_register(frr_fini, zebra_sb_fini);

	return 0;
}

/* clang-format off */
FRR_MODULE_SETUP(
	.name = "zebra_southbound",
	.version = "0.0.1",
	.description = "Vendor data plane plugin for zebra.",
	.init = zebra_southbound_init,
);
/* clang-format on */
