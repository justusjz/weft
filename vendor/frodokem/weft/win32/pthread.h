/*
 * Weft: the one part of <pthread.h> liboqs's SHA-3 uses (pthread_once, to
 * pick the Keccak implementation once), for Windows, which has no
 * pthreads: Windows's one-time initialization (InitOnceExecuteOnce), which
 * likewise runs the function exactly once and makes concurrent callers
 * wait for it. Only on the include path for Windows builds.
 */
#ifndef WEFT_FRODO_WIN32_PTHREAD_H
#define WEFT_FRODO_WIN32_PTHREAD_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef INIT_ONCE pthread_once_t;
#define PTHREAD_ONCE_INIT INIT_ONCE_STATIC_INIT

static BOOL CALLBACK weft_frodo_run_once(PINIT_ONCE once, PVOID routine, PVOID *context) {
    (void)once;
    (void)context;
    ((void (*)(void))routine)();
    return TRUE;
}

static inline int pthread_once(pthread_once_t *once, void (*routine)(void)) {
    /* a function pointer as PVOID: fine on Windows, where both are 64 bits */
    return InitOnceExecuteOnce(once, weft_frodo_run_once, (PVOID)routine, NULL) ? 0 : 1;
}

#endif
