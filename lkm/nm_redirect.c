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

typedef unsigned long (*nm_rd_fn)(unsigned long, unsigned long, unsigned long,
				  unsigned long, unsigned long, unsigned long);

static unsigned long nm_rd_site;

/* Not a tail call: the probe lets a call through when x30 is this return site. */
noinline __nocfi unsigned long nm_rd_call6(unsigned long fn, unsigned long a0,
					   unsigned long a1, unsigned long a2,
					   unsigned long a3, unsigned long a4,
					   unsigned long a5)
{
	unsigned long r;

	asm volatile("" : "+r"(fn));
	r = ((nm_rd_fn)fn)(a0, a1, a2, a3, a4, a5);
	asm volatile("" : "+r"(r));
	return r;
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
