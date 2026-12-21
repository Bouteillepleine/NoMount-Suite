#ifndef _NM_REDIRECT_H
#define _NM_REDIRECT_H

#include <linux/kprobes.h>
#include <linux/types.h>

/* wrapper has sym's signature, calls rd->orig through nm_rd_call and ends with nm_rd_leave(). */
struct nm_rd {
	const char *sym;
	unsigned long at;	/* set where sym is found by scanning, not by name */
	void *wrapper;
	bool (*gate)(struct pt_regs *regs);
	bool entry;	/* bl may patch its entry when no call-site scan covers it */
	unsigned long orig;
	struct kprobe kp;
	bool armed;
	bool kp_on;
	bool bl;
	u8 bl_slot;
};

int nm_rd_init(void);
int nm_rd_arm(struct nm_rd *rd);
void nm_rd_disarm(struct nm_rd *rd);
void nm_rd_leave(void);

unsigned long nm_rd_call6(unsigned long fn, unsigned long a0, unsigned long a1,
			  unsigned long a2, unsigned long a3, unsigned long a4,
			  unsigned long a5);

static inline unsigned long nm_rd_call(unsigned long fn, unsigned long a0, unsigned long a1,
				       unsigned long a2, unsigned long a3, unsigned long a4)
{
	return nm_rd_call6(fn, a0, a1, a2, a3, a4, 0);
}

/* From a kprobe pre-handler at a function's entry: return val to its caller. The BRK keeps
 * the BTYPE the caller's blr set, and LR is no landing pad, so a BTI kernel faults unless
 * it is cleared. */
static inline void nm_kp_return(struct pt_regs *regs, unsigned long val)
{
	regs->regs[0] = val;
#ifdef PSR_BTYPE_MASK
	regs->pstate &= ~PSR_BTYPE_MASK;
#endif
	instruction_pointer_set(regs, regs->regs[30]);
}

#endif
