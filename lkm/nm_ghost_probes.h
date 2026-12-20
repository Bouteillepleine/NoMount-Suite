#ifndef _NM_GHOST_PROBES_H
#define _NM_GHOST_PROBES_H

#include <linux/types.h>

int nm_ghost_ctl_fwd(const char *buf, size_t count);
int nm_ghost_get_rule_fwd(int idx, char *out, size_t outsz);

int nm_ghost_probes_init(void);
void nm_ghost_probes_exit(void);

/* Which of names[] the function host calls with a bl (bit i for names[i]); init only. */
unsigned long nm_gp_calls(const char *host, const char * const *names, size_t n,
			  unsigned long *start);
/* The same, counting a tail call (b) as a call. */
unsigned long nm_gp_reaches(const char *host, const char * const *names, size_t n,
			    unsigned long *start);

/* host's address and size, as nm_gp_calls() reads it; init only. */
int nm_gp_range(const char *host, unsigned long *start, unsigned long *size);
/* The addresses of host's bl instructions to callee, in order: how many, or -E2BIG past max. */
int nm_gp_sites(const char *host, const char *callee, unsigned long *sites, int max);

/* ghost.c's path buffer: allocated before any guard arms, freed after they are gone. */
int ghost_pathbuf_init(void);
void ghost_pathbuf_exit(void);

#endif
