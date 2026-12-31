/* What WASI has no notion of. Everything here fails the way an old kernel would. */
#include "phox_compat.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#define UNSUPPORTED(ret) do { errno = ENOSYS; return ret; } while (0)

/* Processes: there are none. */
FILE *popen(const char *c, const char *m) { (void) c; (void) m; UNSUPPORTED(NULL); }
int pclose(FILE *f) { (void) f; UNSUPPORTED(-1); }
pid_t fork(void) { UNSUPPORTED(-1); }
pid_t wait(int *s) { (void) s; errno = ECHILD; return -1; }
pid_t waitpid(pid_t p, int *s, int o) { (void) p; (void) s; (void) o; errno = ECHILD; return -1; }
int kill(pid_t p, int s) { (void) p; (void) s; UNSUPPORTED(-1); }
pid_t getppid(void) { return 1; }

/* Users: one, with no name. Files on WASI have uid 0, so 0 owns what it sees. */
uid_t getuid(void) { return 0; }
uid_t geteuid(void) { return 0; }
gid_t getgid(void) { return 0; }
gid_t getegid(void) { return 0; }
int getgroups(int n, gid_t *l) { (void) n; (void) l; return 0; }
int setuid(uid_t u) { (void) u; errno = EPERM; return -1; }
int setgid(gid_t g) { (void) g; errno = EPERM; return -1; }
int initgroups(const char *u, gid_t g) { (void) u; (void) g; errno = EPERM; return -1; }
struct passwd *getpwnam(const char *n) { (void) n; return NULL; }
struct passwd *getpwuid(uid_t u) { (void) u; return NULL; }
int getpwnam_r(const char *n, struct passwd *p, char *b, size_t l, struct passwd **r) { (void) n; (void) p; (void) b; (void) l; *r = NULL; return 0; }
int getpwuid_r(uid_t u, struct passwd *p, char *b, size_t l, struct passwd **r) { (void) u; (void) p; (void) b; (void) l; *r = NULL; return 0; }
struct group *getgrnam(const char *n) { (void) n; return NULL; }
struct group *getgrgid(gid_t g) { (void) g; return NULL; }
int chown(const char *p, uid_t u, gid_t g) { (void) p; (void) u; (void) g; errno = EPERM; return -1; }
int lchown(const char *p, uid_t u, gid_t g) { return chown(p, u, g); }
int fchown(int f, uid_t u, gid_t g) { (void) f; return chown("", u, g); }
mode_t umask(mode_t m) { (void) m; return 022; }

int getdtablesize(void) { return 1024; }
int madvise(void *a, size_t l, int v) { (void) a; (void) l; (void) v; UNSUPPORTED(-1); }

/* Old-style lookups, on top of getaddrinfo(), which asks the host. */
int gethostbyname_r(const char *name, struct hostent *h, char *buf, size_t len, struct hostent **result, int *err)
{
	struct { struct in_addr addr[16]; char *list[17], *aliases[1]; } *d = (void *) buf;
	struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *found, *a;
	size_t n = 0;

	*result = NULL;
	if (len < sizeof(*d) + strlen(name) + 1) {
		return errno = ERANGE;
	}
	if (getaddrinfo(name, NULL, &hints, &found)) {
		*err = HOST_NOT_FOUND;
		return ENOENT;
	}
	for (a = found; a && n < 16; a = a->ai_next, n++) {
		d->addr[n] = ((struct sockaddr_in *) a->ai_addr)->sin_addr;
		d->list[n] = (char *) &d->addr[n];
	}
	freeaddrinfo(found);
	d->list[n] = d->aliases[0] = NULL;
	h->h_name = strcpy((char *) (d + 1), name);
	h->h_aliases = d->aliases;
	h->h_addrtype = AF_INET;
	h->h_length = sizeof(struct in_addr);
	h->h_addr_list = d->list;
	*result = h;
	return 0;
}

/* syslog() is dropped: PHP's own log goes through the host. */
void openlog(const char *i, int o, int f) { (void) i; (void) o; (void) f; }
void syslog(int p, const char *f, ...) { (void) p; (void) f; }
void closelog(void) {}

static int temp_name(char *t)
{
	static const char set[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	size_t n = strlen(t);
	unsigned char r[6];
	if (n < 6 || memcmp(t + n - 6, "XXXXXX", 6)) {
		errno = EINVAL;
		return -1;
	}
	if (getentropy(r, sizeof(r))) {
		return -1;
	}
	for (int i = 0; i < 6; i++) {
		t[n - 6 + i] = set[r[i] % 36];
	}
	return 0;
}
int mkstemp(char *t)
{
	size_t n = strlen(t);
	for (int i = 0; i < 100; i++) {
		if (temp_name(t)) {
			return -1;
		}
		int fd = open(t, O_RDWR | O_CREAT | O_EXCL, 0600);
		if (fd >= 0 || errno != EEXIST) {
			return fd;
		}
		memcpy(t + n - 6, "XXXXXX", 6);
	}
	return -1;
}
char *mktemp(char *t) { if (temp_name(t)) { *t = 0; } return t; }
