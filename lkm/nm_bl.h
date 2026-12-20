#ifndef _NM_BL_H
#define _NM_BL_H

struct nm_rd;

/* Redirect backend that rewrites every direct `bl`/`b` to rd->sym in kernel text instead
 * of trapping on a kprobe. bl=0 kprobes (default), bl=1 patch, bl=2 scan and log only. */
#ifdef NM_BL
int nm_bl_arm(struct nm_rd *rd);
void nm_bl_disarm(struct nm_rd *rd);
#else
static inline int nm_bl_arm(struct nm_rd *rd) { return -EOPNOTSUPP; }
static inline void nm_bl_disarm(struct nm_rd *rd) { }
#endif

#endif
