/* The sandbox has no group database. Lookups find nobody. */
#ifndef PHOX_GRP_H
#define PHOX_GRP_H
#include <sys/types.h>
struct group { char *gr_name, *gr_passwd; gid_t gr_gid; char **gr_mem; };
struct group *getgrnam(const char *);
struct group *getgrgid(gid_t);
#endif
