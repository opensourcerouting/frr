// SPDX-License-Identifier: ISC
/*
 * RCU external-thread registration / teardown tests
 *
 * Copyright (C) 2026 ATCorp
 * Jafar Al-Gharaibeh
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <assert.h>
#include <pthread.h>

#include "frrcu.h"
#include "frratomic.h"
#include "memory.h"
#include "seqlock.h"
#include "printfrr.h"

#define NWORKERS 8

enum worker_mode {
	/* Tokio-style: explicit unprepare(NULL), including a second call */
	MODE_EXPLICIT_UNPREPARE,
	/* rely on pthread_key destructor at thread exit */
	MODE_DESTRUCTOR,
};

struct worker_arg {
	enum worker_mode mode;
	int id;
};

static void *worker(void *arg)
{
	struct worker_arg *wa = arg;
	struct rcu_thread *rt;
	struct rcu_local_state st;

	rt = rcu_thread_new(NULL);
	assert(rt);
	rcu_thread_start(rt);

	/* rcu_thread_new(NULL) must leave the thread holding an epoch */
	st = rcu_local_state();
	assert(st.seq_local & SEQLOCK_HELD);

	rcu_assert_read_locked();
	rcu_read_lock();
	rcu_assert_read_locked();
	rcu_read_unlock();
	rcu_assert_read_locked();

	if (wa->mode == MODE_EXPLICIT_UNPREPARE) {
		rcu_thread_unprepare(NULL);
		/* second call must be a no-op (no abort / double-free) */
		rcu_thread_unprepare(NULL);
	}

	return NULL;
}

static void run_workers(enum worker_mode mode, const char *label)
{
	pthread_t thr[NWORKERS];
	struct worker_arg args[NWORKERS];
	int i, err;

	printfrr("rcu: %s (%d workers)...\n", label, NWORKERS);

	for (i = 0; i < NWORKERS; i++) {
		args[i].mode = mode;
		args[i].id = i;
		err = pthread_create(&thr[i], NULL, worker, &args[i]);
		assert(err == 0);
	}

	for (i = 0; i < NWORKERS; i++) {
		err = pthread_join(thr[i], NULL);
		assert(err == 0);
	}
}

/*
 * Thread teardown racing with the sweeper: short-lived threads end through
 * the pthread_key destructor while another thread keeps advancing the RCU
 * epoch.  The ending thread must not touch its rcu_thread after the
 * sweeper could have freed it (ASAN: heap-use-after-free in
 * seqlock_release from rcu_thread_unprepare).
 */
#define RACE_ROUNDS 2000
#define RACE_PAR    4

struct churn_item {
	struct rcu_head rcu_head;
};

static _Atomic bool churn_stop;

static void *churn(void *arg)
{
	struct rcu_thread *rt = rcu_thread_new(NULL);
	struct churn_item *item;

	rcu_thread_start(rt);
	rcu_read_unlock();

	while (!atomic_load_explicit(&churn_stop, memory_order_relaxed)) {
		rcu_read_lock();
		item = XCALLOC(MTYPE_TMP, sizeof(*item));
		rcu_free(MTYPE_TMP, item, rcu_head);
		rcu_read_unlock();
	}
	rcu_read_lock();
	return NULL;
}

static void *short_lived(void *arg)
{
	/* like frr_pthread_inner(): the parent prepared rt */
	rcu_thread_start(arg);
	rcu_read_unlock();
	rcu_read_lock();
	/* thread exit runs rcu_thread_end() via the pthread_key destructor */
	return NULL;
}

static void test_teardown_race(void)
{
	pthread_t churner, thr[RACE_PAR];
	struct rcu_thread *rt;
	int i, j;

	printfrr("rcu: teardown vs. sweeper (%d threads)...\n", RACE_ROUNDS * RACE_PAR);

	/* like frr_pthread_run(): threads are prepared by the parent, one
	 * at a time, while it holds RCU; it releases RCU while they run,
	 * as the main event loop does.
	 */
	assert(pthread_create(&churner, NULL, churn, NULL) == 0);
	for (i = 0; i < RACE_ROUNDS; i++) {
		for (j = 0; j < RACE_PAR; j++) {
			rt = rcu_thread_prepare();
			assert(pthread_create(&thr[j], NULL, short_lived, rt) == 0);
		}
		rcu_read_unlock();
		for (j = 0; j < RACE_PAR; j++)
			assert(pthread_join(thr[j], NULL) == 0);
		rcu_read_lock();
	}
	atomic_store_explicit(&churn_stop, true, memory_order_relaxed);
	assert(pthread_join(churner, NULL) == 0);
}

static void test_prepare_failed_create(void)
{
	struct rcu_thread *rt;

	printfrr("rcu: prepare + unprepare without start...\n");

	/* main thread is RCU-held from rcu_preinit() */
	rcu_assert_read_locked();
	rt = rcu_thread_prepare();
	assert(rt);
	/* simulate pthread_create() failure */
	rcu_thread_unprepare(rt);
}

int main(int argc, char **argv)
{
	struct rcu_stats stats;

	test_prepare_failed_create();
	run_workers(MODE_EXPLICIT_UNPREPARE, "explicit unprepare(NULL)");
	run_workers(MODE_DESTRUCTOR, "destructor cleanup");
	test_teardown_race();

	/* all external threads gone; shutdown must see only main */
	rcu_stats(&stats);
	assert(stats.rcu_active);
	assert(stats.holding >= 1);

	printfrr("rcu: rcu_shutdown...\n");
	rcu_shutdown();

	printfrr("rcu: OK\n");
	return 0;
}
