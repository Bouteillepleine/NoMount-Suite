/* A kprobe pre-handler that enters a module wrapper in place of the probed function.
 * No per-call instance, so a thread flood cannot switch the guard off (kretprobe pools can). */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/string.h>
#include <linux/ptrace.h>

#include "nm_oot.h"
#include "nm_redirect.h"
#include "nm_bl.h"

#ifndef __nocfi
#define __nocfi
#endif

static unsigned long nm_rd_site;

/* Not a tail call: the probe lets a call through when x30 is this return site, or when x15
 * holds this target's mark: a kretprobe armed after ours runs first and has replaced x30. */
#define nm_rd_mark(fn) (nm_rd_site ^ (fn))

noinline __nocfi unsigned long nm_rd_call6(unsigned long fn, unsigned long a0,
					   unsigned long a1, unsigned long a2,
					   unsigned long a3, unsigned long a4,
					   unsigned long a5)
{
	register unsigned long x0 asm("x0") = a0;
	register unsigned long x1 asm("x1") = a1;
	register unsigned long x2 asm("x2") = a2;
	register unsigned long x3 asm("x3") = a3;
	register unsigned long x4 asm("x4") = a4;
	register unsigned long x5 asm("x5") = a5;
	register unsigned long x15 asm("x15") = nm_rd_mark(fn);
	register unsigned long x16 asm("x16") = fn;

	asm volatile("blr x16\n\tmov x15, xzr"
		     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5),
		       "+r"(x15), "+r"(x16)
		     : : "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x17",
		       "x30", "cc", "memory");
	return x0;
}

static noinline unsigned long nm_rd_where(unsigned long a0, unsigned long a1,
					  unsigned long a2, unsigned long a3,
					  unsigned long a4, unsigned long a5)
{
	return (unsigned long)__builtin_return_address(0);
}

static int nm_rd_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct nm_rd *rd = container_of(p, struct nm_rd, kp);

	/* Cleared, so that a target calling itself is not let through by it. */
	if (regs->regs[15] == nm_rd_mark(rd->orig)) {
		regs->regs[15] = 0;
		return 0;
	}
	if (regs->regs[30] == nm_rd_site || !rd->gate(regs) || !try_module_get(THIS_MODULE))
		return 0;
#ifdef PSR_BTYPE_MASK
	regs->pstate &= ~PSR_BTYPE_MASK;
#endif
	instruction_pointer_set(regs, (unsigned long)rd->wrapper);
	return 1;
}

void nm_rd_leave(void)
{
	module_put(THIS_MODULE);
}

int nm_rd_init(void)
{
	char buf[KSYM_SYMBOL_LEN];
	unsigned long site;

	if (nm_rd_site)
		return 0;
	site = nm_rd_call((unsigned long)nm_rd_where, 0, 0, 0, 0, 0);
	snprintf(buf, sizeof(buf), "%pS", (void *)site);
	if (strncmp(buf, "nm_rd_call", 10) || !strchr(buf, '+')) {
		pr_warn("nomount: redirect: return site %s is not inside nm_rd_call\n", buf);
		return -ENOENT;
	}
	nm_rd_site = site;
	return 0;
}

int nm_rd_arm(struct nm_rd *rd)
{
	int rc;

	if (!nm_rd_site)
		return -ENOENT;
	rd->orig = rd->at ? rd->at : nm_oot_lookup_opt(rd->sym);
	if (!rd->orig)
		return -ENOENT;
	rc = nm_bl_arm(rd);
	if (rc >= 0) {
		rd->bl = true;
		rd->armed = true;
		/* > 0: some call sites stay on bl after a failed patch; a kprobe covers the rest. */
		if (!rc)
			return 0;
	}
	memset(&rd->kp, 0, sizeof(rd->kp));
	if (rd->at)
		rd->kp.addr = (kprobe_opcode_t *)rd->at;
	else
		rd->kp.symbol_name = rd->sym;
	rd->kp.pre_handler = nm_rd_pre;
	rc = register_kprobe(&rd->kp);
	if (rc)
		return rc;
	if ((unsigned long)rd->kp.addr != rd->orig) {
		unregister_kprobe(&rd->kp);
		return -EFAULT;
	}
	rd->kp_on = true;
	rd->armed = true;
	return 0;
}

void nm_rd_disarm(struct nm_rd *rd)
{
	if (!rd->armed)
		return;
	rd->armed = false;
	if (rd->kp_on) {
		rd->kp_on = false;
		unregister_kprobe(&rd->kp);
	}
	if (rd->bl) {
		rd->bl = false;
		nm_bl_disarm(rd);
	}
}
