#include <errno.h>

/* Thread affinity is optional and not exposed by Android's bionic libc. */
#define pthread_setaffinity_np(thread, size, cpuset) (ENOSYS)
