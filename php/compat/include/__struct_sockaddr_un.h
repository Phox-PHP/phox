/* wasi-libc leaves sun_path out. PHP wants the field even if AF_UNIX fails. */
#ifndef __wasilibc___struct_sockaddr_un_h
#define __wasilibc___struct_sockaddr_un_h
#include <__typedef_sa_family_t.h>
struct sockaddr_un { __attribute__((aligned(__BIGGEST_ALIGNMENT__))) sa_family_t sun_family; char sun_path[108]; };
#endif
