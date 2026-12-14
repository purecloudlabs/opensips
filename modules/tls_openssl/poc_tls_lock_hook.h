/*
 * GCVCALLP-3734 POC ONLY - DO NOT MERGE.
 *
 * Fault-injection hook used to reproduce the shutdown hang where the
 * attendant spins forever on tls_global_lock in tcp_destroy() ->
 * openssl_tls_conn_shutdown() until sig_alarm_abort() fires after
 * SHUTDOWN_TIMEOUT (60s).
 *
 * The hook is called right after a worker takes tls_global_lock. It is
 * inert unless the trigger file exists. Arm it at runtime, after OpenSIPS
 * is up, from inside the container:
 *
 *   echo crash > /tmp/poc_tls_lock   # worker segfaults while holding the lock
 *   echo hang  > /tmp/poc_tls_lock   # worker blocks forever holding the lock
 *
 * The first worker to reach the hook atomically renames the trigger to
 * /tmp/poc_tls_lock.fired, so the fault fires exactly once.
 *
 * Expected results:
 *   crash: attendant logs "terminating due to SIGCHLD", SIGKILLs the TLS
 *          workers spinning on the lock after 5s, then hangs in cleanup and
 *          aborts ~60s later with "BUG - shutdown timeout triggered".
 *   hang:  TLS traffic stalls; on SIGTERM the same 5s + 60s sequence.
 */

#ifndef _POC_TLS_LOCK_HOOK_H_
#define _POC_TLS_LOCK_HOOK_H_

#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#include "../../globals.h"
#include "../../dprint.h"

#define POC_TLS_LOCK_TRIGGER "/tmp/poc_tls_lock"
#define POC_TLS_LOCK_FIRED   "/tmp/poc_tls_lock.fired"

static inline void poc_tls_lock_hook(const char *where)
{
	char mode[16];
	int fd, n = 0;

	/* only workers; never the attendant (process_no 0) */
	if (process_no == 0)
		return;

	/* cheap when not armed: rename() of a missing file fails with ENOENT.
	 * rename() is atomic, so only one process wins and fires. */
	if (rename(POC_TLS_LOCK_TRIGGER, POC_TLS_LOCK_FIRED) != 0)
		return;

	fd = open(POC_TLS_LOCK_FIRED, O_RDONLY);
	if (fd >= 0) {
		n = read(fd, mode, sizeof(mode) - 1);
		close(fd);
	}
	if (n < 0)
		n = 0;
	mode[n] = '\0';

	if (strncmp(mode, "crash", 5) == 0) {
		LM_CRIT("GCVCALLP-3734 POC: process %d (pid %d) crashing while "
			"holding tls_global_lock in %s\n", process_no, getpid(), where);
		*(volatile int *)0 = 0;	/* SIGSEGV, lock never released */
	} else if (strncmp(mode, "hang", 4) == 0) {
		LM_CRIT("GCVCALLP-3734 POC: process %d (pid %d) hanging while "
			"holding tls_global_lock in %s\n", process_no, getpid(), where);
		for (;;)
			pause();	/* only SIGKILL gets us out */
	} else {
		LM_CRIT("GCVCALLP-3734 POC: unknown mode '%s' in %s, ignoring "
			"(use 'crash' or 'hang')\n", mode, POC_TLS_LOCK_FIRED);
	}
}

#endif /* _POC_TLS_LOCK_HOOK_H_ */
