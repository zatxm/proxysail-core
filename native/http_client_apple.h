#include <stdint.h>
#include <stddef.h>
void *proxysail_apple_session(int port, const char *user, const char *password, int minimum, int maximum);
void proxysail_apple_start(void *session, uintptr_t handle, const char *url, const char *method, const char *headers, void *body, size_t length);
void proxysail_apple_cancel(void *session, uintptr_t handle);
void proxysail_apple_finish(void *session);
void proxysail_apple_retain(void *session);
void proxysail_apple_release(void *session);
char *proxysail_apple_network(void);
