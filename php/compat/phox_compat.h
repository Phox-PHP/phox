/* Force-included into every PHP file. Declares the Unix calls that WASI has no
 * notion of. phox_compat.c makes them fail, or answer something harmless. The sandbox
 * does not filter these: there is no import behind them, so there is nothing to bypass. */
#ifndef PHOX_COMPAT_H
#define PHOX_COMPAT_H
#ifndef __ASSEMBLER__
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#ifdef __cplusplus
extern "C" {
#endif
/* The compiler only turns the plain names into wasm exceptions, and there is no
 * signal mask to save. */
#undef sigsetjmp
#undef siglongjmp
#define sigsetjmp(buf, save) setjmp(buf)
#define siglongjmp longjmp
#ifndef PF_UNIX
# define PF_UNIX AF_UNIX
#endif
#ifndef MSG_OOB
# define MSG_OOB 1
#endif
FILE *popen(const char *, const char *);
int pclose(FILE *);
int chown(const char *, uid_t, gid_t);
int lchown(const char *, uid_t, gid_t);
int fchown(int, uid_t, gid_t);
mode_t umask(mode_t);
uid_t getuid(void);
uid_t geteuid(void);
gid_t getgid(void);
gid_t getegid(void);
int getgroups(int, gid_t *);
pid_t getppid(void);
pid_t fork(void);
int setuid(uid_t);
int setgid(gid_t);
int initgroups(const char *, gid_t);
int getdtablesize(void);
int kill(pid_t, int);
char *mktemp(char *);
int mkstemp(char *);
int dup(int);
int dup2(int, int);
#ifdef __cplusplus
}
#endif
#endif
#endif
