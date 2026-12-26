// SPDX-License-Identifier: GPL-2.0
/* Branch-link redirect backend: no BRK, no single-step, so a redirected function costs a
 * stat() or open() a few direct branches instead of two exceptions per call.
 *
 * Every direct `bl sym` / `b sym` in kernel text is rewritten to a module thunk. The thunk
 * asks the redirect's gate and enters the wrapper or the original with the caller's own
 * registers, so both return straight to the caller. A target is taken only when nothing
 * reaches it except those branches: a conditional branch, an adr/adrp+add or a stored
 * pointer to it means an indirect caller this cannot see, and the kprobe stays.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/cpu.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/ptrace.h>
#include <linux/sizes.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <asm/byteorder.h>

#include "nm_oot.h"
#include "nm_hide.h"
#include "nm_redirect.h"
#include "nm_bl.h"

#ifndef __nocfi
#define __nocfi
#endif

#define NM_BL_SLOTS	32
#define NM_BL_MAXSITES	256
#define NM_BL_RANGE	(SZ_128M - SZ_4K)

#if __has_attribute(__uninitialized__)
#define NM_BL_NOINIT __attribute__((__uninitialized__))
#else
#define NM_BL_NOINIT
#endif

static int nm_bl_mode;

/* Own parser: param_ops_int is exported only through a macro, and it takes any int. */
static int nm_bl_param_set(const char *val, const struct kernel_param *kp)
{
	int v, rc = kstrtoint(val, 0, &v);

	if (rc)
		return rc;
	if (v < 0 || v > 2)
		return -EINVAL;
	*(int *)kp->arg = v;
	return 0;
}

static const struct kernel_param_ops nm_bl_param_ops = { .set = nm_bl_param_set };
module_param_cb(bl, &nm_bl_param_ops, &nm_bl_mode, 0);
MODULE_PARM_DESC(bl, "redirect backend: 0 kprobe (default), 1 patch call sites, 2 scan and log only");

extern char nm_bl_thunks[];
extern u32 nm_bl_ethunks[], nm_bl_stubs[];
unsigned long nm_bl_decide(unsigned int slot, unsigned long *args);

/* One allocation per redirect: addr[MAXSITES], then orig[], then patched[]. */
struct nm_bl_rec {
	struct nm_rd *rd;
	int n;
	void **addr;
	u32 *orig;
	u32 *patched;
	unsigned long fn;	/* entry patch: the function, while rd->orig is its stub */
};

static struct nm_bl_rec nm_bl_slot[NM_BL_SLOTS];
static DEFINE_MUTEX(nm_bl_lock);

static unsigned long nm_bl_stext, nm_bl_etext;
/* Under protected KVM the hypervisor owns these, and a host read of one is an abort the
 * kernel oopses on. Nothing in them calls or points to a kernel function. */
static const char * const nm_bl_hyp[][2] = {
	{ "__hyp_idmap_text_start", "__hyp_idmap_text_end" },
	{ "__hyp_text_start", "__hyp_text_end" },
	{ "__hyp_rodata_start", "__hyp_rodata_end" },
	{ "__hyp_data_start", "__hyp_data_end" },
	{ "__hyp_bss_start", "__hyp_bss_end" },
};
#define NM_BL_HOLES ARRAY_SIZE(nm_bl_hyp)
static unsigned long nm_bl_hole[NM_BL_HOLES][2];
static int (*nm_bl_patch_fn)(void *addrs[], u32 insns[], int cnt);
static struct mutex *nm_bl_text_mutex;
static void (*nm_bl_sync_tasks)(void);
static struct kprobe *(*nm_bl_get_kprobe)(void *addr);
static bool nm_bl_ready;
/* All under nm_bl_lock. */
static char nm_bl_symbuf[KSYM_SYMBOL_LEN];
static void *nm_bl_undo_addr[NM_BL_MAXSITES];
static u32 nm_bl_undo_insn[NM_BL_MAXSITES];

/* Called from nm_bl_tramp with the caller's x0-x7 in args. */
unsigned long nm_bl_decide(unsigned int slot, unsigned long *args)
{
	struct nm_rd *rd = READ_ONCE(nm_bl_slot[slot].rd);
	/* Gates read regs[0..2] only; skip INIT_STACK_ALL_ZERO's memset on every call. */
	struct pt_regs regs NM_BL_NOINIT;

	memcpy(regs.regs, args, 8 * sizeof(unsigned long));
	if (rd->gate(&regs) && try_module_get(THIS_MODULE))
		return (unsigned long)rd->wrapper;
	return rd->orig;
}

/* Where a pointer to a function can be stored. Looked up once: before 6.1 each lookup walks
 * every symbol. */
static const char *const nm_bl_data_sym[3][2] = {
	{ "__start_rodata", "__end_rodata" },
	{ "_sdata", "_edata" },
	{ "__bss_start", "__bss_stop" },
};
static unsigned long nm_bl_data[3][2];

static int nm_bl_init(void)
{
	int i;

	if (nm_bl_ready)
		return 0;
	for (i = 0; i < NM_BL_HOLES; i++) {
		unsigned long lo = nm_oot_lookup_opt(nm_bl_hyp[i][0]),
			      hi = nm_oot_lookup_opt(nm_bl_hyp[i][1]);

		if (!lo != !hi || hi < lo) {
			pr_warn("nomount: bl: %s %d, %s %d in kallsyms; redirects stay kprobes\n",
				nm_bl_hyp[i][0], !!lo, nm_bl_hyp[i][1], !!hi);
			return -ENOENT;
		}
		nm_bl_hole[i][0] = lo;
		nm_bl_hole[i][1] = hi;
	}
	for (i = 0; i < 3; i++) {
		nm_bl_data[i][0] = nm_oot_lookup_opt(nm_bl_data_sym[i][0]);
		nm_bl_data[i][1] = nm_oot_lookup_opt(nm_bl_data_sym[i][1]);
	}
	nm_bl_stext = nm_oot_lookup_opt("_stext");
	nm_bl_etext = nm_oot_lookup_opt("_etext");
	nm_bl_patch_fn = (void *)nm_oot_lookup_opt("aarch64_insn_patch_text");
	nm_bl_text_mutex = (void *)nm_oot_lookup_opt("text_mutex");
	nm_bl_sync_tasks = (void *)nm_oot_lookup_opt("synchronize_rcu_tasks");
	nm_bl_get_kprobe = (void *)nm_oot_lookup_opt("get_kprobe");
	if (!nm_bl_stext || nm_bl_etext <= nm_bl_stext || !nm_bl_patch_fn) {
		pr_warn("nomount: bl: _stext %d, _etext %d, aarch64_insn_patch_text %d in kallsyms; redirects stay kprobes\n",
			!!nm_bl_stext, !!nm_bl_etext, !!nm_bl_patch_fn);
		return -ENOENT;
	}
	nm_bl_ready = true;
	return 0;
}

static long nm_bl_sext(u32 v, int bits)
{
	return (long)((u64)v << (64 - bits)) >> (64 - bits);
}

/* Moves *a past any hypervisor range it is in and returns where the next one starts, or b. */
static unsigned long nm_bl_run(unsigned long *a, unsigned long b)
{
	unsigned long end = b;
	bool moved;
	int i;

	do {
		moved = false;
		for (i = 0; i < NM_BL_HOLES; i++)
			if (nm_bl_hole[i][0] <= *a && *a < nm_bl_hole[i][1]) {
				*a = ALIGN(nm_bl_hole[i][1], 4);
				moved = true;
			}
	} while (moved);
	for (i = 0; i < NM_BL_HOLES; i++)
		if (nm_bl_hole[i][0] > *a && nm_bl_hole[i][0] < end)
			end = nm_bl_hole[i][0];
	return end;
}

/* What the instruction at pc does with target: 1 a b/bl to it, -1 any other reference, 0 none.
 * end bounds the adrp's look-ahead. */
static int nm_bl_ref(unsigned long pc, u32 insn, unsigned long target, unsigned long end)
{
	if ((insn & 0x7c000000) == 0x14000000)
		return pc + nm_bl_sext((insn & 0x03ffffff) << 2, 28) == target;
	if ((insn & 0xff000010) == 0x54000000 || (insn & 0x7e000000) == 0x34000000)
		return pc + nm_bl_sext(((insn >> 5) & 0x7ffff) << 2, 21) == target ? -1 : 0;
	if ((insn & 0x7e000000) == 0x36000000)
		return pc + nm_bl_sext(((insn >> 5) & 0x3fff) << 2, 16) == target ? -1 : 0;
	if ((insn & 0x9f000000) == 0x10000000)
		return pc + nm_bl_sext(((insn >> 3) & 0x1ffffc) | ((insn >> 29) & 3), 21) == target ?
			-1 : 0;
	if ((insn & 0x9f000000) == 0x90000000) {
		unsigned long page = (pc & ~0xfffUL) +
			(nm_bl_sext(((insn >> 3) & 0x1ffffc) | ((insn >> 29) & 3), 21) << 12);
		u32 rd = insn & 0x1f;
		int i;

		if (page != (target & ~0xfffUL))
			return 0;
		for (i = 1; i <= 16 && pc + 4 * i + 4 <= end; i++) {
			u32 next = le32_to_cpu(*(const __le32 *)(pc + 4 * i));

			if ((next & 0xffc00000) == 0x91000000 && ((next >> 5) & 0x1f) == rd &&
			    ((next >> 10) & 0xfff) == (target & 0xfff))
				return -1;
		}
	}
	return 0;
}

static bool nm_bl_stored(int sec, unsigned long target)
{
	unsigned long a = nm_bl_data[sec][0], b = nm_bl_data[sec][1], end, p;

	if (!a || b <= a)
		return false;
	for (; a < b; a = end) {
		end = nm_bl_run(&a, b);
		for (p = ALIGN(a, 8); p + 8 <= end; p += 8)
			if (*(const unsigned long *)p == target)
				return true;
	}
	return false;
}

#define NM_INSN_NOP	0xd503201f
#define NM_INSN_KPROBE_BRK	0xd4200080	/* BRK #KPROBES_BRK_IMM */
#define NM_INSN_PACIASP	0xd503233f
#define NM_INSN_PACIBSP	0xd503237f
#define NM_INSN_AUTIASP	0xd50323bf
#define NM_INSN_AUTIBSP	0xd50323ff

static bool nm_bl_is_pad(u32 insn)
{
	return insn == 0xd503245f || insn == 0xd503249f || insn == 0xd50324df ||
	       insn == NM_INSN_PACIASP || insn == NM_INSN_PACIBSP;
}

/* Does a function start at addr? kallsyms puts it at offset 0. */
static bool nm_bl_fn_start(unsigned long addr)
{
	snprintf(nm_bl_symbuf, sizeof(nm_bl_symbuf), "%pS", (void *)addr);
	return strstr(nm_bl_symbuf, "+0x0/") != NULL;
}

/* kCFI keeps a type hash in the word before a function, or before the NOPs ftrace can put
 * ahead of one. A hash that decodes as a b/bl is no call site, and rewriting it fails the
 * next indirect call's CFI check. */
static bool nm_bl_cfi_word(unsigned long pc)
{
#if (defined(CONFIG_CFI_CLANG) || defined(CONFIG_CFI)) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	unsigned long a;

	for (a = pc + 4; a <= pc + 12 && a + 4 <= nm_bl_etext; a += 4) {
		if (nm_bl_fn_start(a))
			return true;
		if (le32_to_cpu(*(const __le32 *)a) != NM_INSN_NOP)
			break;
	}
#endif
	return false;
}

/* A kprobe's BRK stands in for the word it replaced, which is what runs there and what the
 * kprobe writes back when it goes. */
static noinline __nocfi bool nm_bl_kprobed(unsigned long pc, unsigned long target,
					   unsigned long end)
{
	struct kprobe *p;
	bool hit;

	if (!nm_bl_get_kprobe)
		return false;
	rcu_read_lock();
	p = nm_bl_get_kprobe((void *)pc);
	hit = p && nm_bl_ref(pc, p->opcode, target, end);
	rcu_read_unlock();
	return hit;
}

/* fn's size from kallsyms, or 0. */
static unsigned long nm_bl_fn_size(unsigned long fn)
{
	unsigned long off, size;
	char *plus, *slash;

	snprintf(nm_bl_symbuf, sizeof(nm_bl_symbuf), "%pS", (void *)fn);
	plus = strrchr(nm_bl_symbuf, '+');
	slash = strrchr(nm_bl_symbuf, '/');
	if (!plus || !slash || slash < plus)
		return 0;
	*slash = 0;
	if (kstrtoul(plus + 1, 16, &off) || off || kstrtoul(slash + 1, 16, &size))
		return 0;
	return size;
}

/* Does a branch in fn's body land on fn..at, the words the entry patch replaces or runs
 * ahead of? A loop head there would enter the trampoline with mid-body registers. */
static bool nm_bl_loops_to(unsigned long fn, unsigned long size, unsigned long at)
{
	unsigned long pc, to;

	for (pc = fn; pc + 4 <= fn + size; pc += 4) {
		u32 insn = le32_to_cpu(*(const __le32 *)pc);

		if ((insn & 0xfc000000) == 0x14000000)
			to = pc + nm_bl_sext((insn & 0x03ffffff) << 2, 28);
		else if ((insn & 0xff000010) == 0x54000000 || (insn & 0x7e000000) == 0x34000000)
			to = pc + nm_bl_sext(((insn >> 5) & 0x7ffff) << 2, 21);
		else if ((insn & 0x7e000000) == 0x36000000)
			to = pc + nm_bl_sext(((insn >> 5) & 0x3fff) << 2, 16);
		else
			continue;
		if (to >= fn && to <= at)
			return true;
	}
	return false;
}

/* br x16 from the trampoline sets BTYPE 01; a BTI kernel faults unless orig takes it. */
static bool nm_bl_landing_ok(unsigned long fn)
{
#ifdef CONFIG_ARM64_BTI_KERNEL
	u32 insn = le32_to_cpu(*(const __le32 *)fn);

	/* str x30, [x18], #8: what paciasp is patched to on a CPU without PAC */
	return nm_bl_is_pad(insn) || insn == 0xf800865e;
#else
	return true;
#endif
}

/* A conditional branch with its target, rewritten for the stub as the inverted condition
 * over a `b` to that target. b.al and b.nv are not conditional and are refused. */
static bool nm_bl_condbr(unsigned long pc, u32 insn, u32 *inv, unsigned long *to)
{
	if ((insn & 0xff000010) == 0x54000000 && (insn & 0xf) < 0xe) {
		*to = pc + nm_bl_sext(((insn >> 5) & 0x7ffff) << 2, 21);
		*inv = ((insn & 0xff00001f) ^ 1) | (2 << 5);
		return true;
	}
	if ((insn & 0x7e000000) == 0x34000000) {
		*to = pc + nm_bl_sext(((insn >> 5) & 0x7ffff) << 2, 21);
		*inv = ((insn & 0xff00001f) ^ 0x01000000) | (2 << 5);
		return true;
	}
	if ((insn & 0x7e000000) == 0x36000000) {
		*to = pc + nm_bl_sext(((insn >> 5) & 0x3fff) << 2, 16);
		*inv = ((insn & 0xfff8001f) ^ 0x01000000) | (2 << 5);
		return true;
	}
	return false;
}

/* Runs the same from a stub: no branch, no PC-relative operand, no hint (a NOP pair is an
 * ftrace site) and not ftrace's mov x9, x30. */
static bool nm_bl_movable(u32 insn)
{
	if (insn == NM_INSN_PACIASP || insn == NM_INSN_PACIBSP)
		return true;
	return (insn & 0x7c000000) != 0x14000000 && (insn & 0xff000010) != 0x54000000 &&
	       (insn & 0x7e000000) != 0x34000000 && (insn & 0x7e000000) != 0x36000000 &&
	       (insn & 0x1f000000) != 0x10000000 && (insn & 0x3b000000) != 0x18000000 &&
	       (insn & 0xfe000000) != 0xd6000000 && (insn & 0xff000000) != 0xd4000000 &&
	       (insn & 0xfffff01f) != NM_INSN_NOP && insn != 0xaa1e03e9;
}

static u32 nm_bl_branch(unsigned long pc, u32 old, unsigned long to)
{
	return (old & 0xfc000000) | (((to - pc) >> 2) & 0x03ffffff);
}

static int nm_bl_scan(struct nm_rd *rd, unsigned long thunk, struct nm_bl_rec *rec,
		      const char **why)
{
	unsigned long a, end, pc, target = rd->orig;
	char ksym[KSYM_NAME_LEN + 10];
	void **addr;
	u32 *orig;
	int n = 0;

	*why = NULL;
	snprintf(ksym, sizeof(ksym), "__ksymtab_%s", rd->sym);
	if (nm_oot_lookup_opt(ksym)) {
		*why = "it is exported, and module call sites are not scanned";
		return -EXDEV;
	}
	if (!nm_bl_landing_ok(target)) {
		*why = "the original has no landing pad for the trampoline's br";
		return -EPERM;
	}
	if (nm_bl_stored(0, target) || nm_bl_stored(1, target) || nm_bl_stored(2, target)) {
		*why = "a pointer to it is stored in kernel data";
		return -EADDRINUSE;
	}
	addr = kcalloc(NM_BL_MAXSITES, sizeof(*addr) + 2 * sizeof(u32), GFP_KERNEL);
	if (!addr)
		return -ENOMEM;
	orig = (u32 *)(addr + NM_BL_MAXSITES);
	for (a = nm_bl_stext; a < nm_bl_etext; a = end) {
		end = nm_bl_run(&a, nm_bl_etext);
		for (pc = a; pc + 4 <= end; pc += 4) {
			u32 insn = le32_to_cpu(*(const __le32 *)pc);
			int r;

			if (!(pc & 0x3fffff))
				cond_resched();
			if (!(pc & 7) && pc + 8 <= end && *(const unsigned long *)pc == target) {
				*why = "its address is a literal in kernel text";
				goto refuse;
			}
			if (insn == NM_INSN_KPROBE_BRK && nm_bl_kprobed(pc, target, end)) {
				*why = "a kprobe sits on a call site";
				goto refuse;
			}
			r = nm_bl_ref(pc, insn, target, end);
			if (!r)
				continue;
			if (r < 0) {
				*why = "a conditional branch or address computation reaches it";
				goto refuse;
			}
			if (nm_bl_cfi_word(pc)) {
				*why = "a call site may be the kCFI type hash ahead of a function";
				goto refuse;
			}
			if (n == NM_BL_MAXSITES) {
				*why = "more call sites than the prototype patches";
				goto refuse;
			}
			if (abs((long)(thunk - pc)) >= NM_BL_RANGE) {
				*why = "the module is out of branch range of a call site";
				goto refuse;
			}
			addr[n] = (void *)pc;
			orig[n++] = insn;
		}
	}
	if (!n) {
		*why = "no direct call site in kernel text";
		goto refuse;
	}
	rec->addr = addr;
	rec->orig = orig;
	rec->patched = orig + NM_BL_MAXSITES;
	rec->n = n;
	return n;
refuse:
	kfree(addr);
	return -ENOENT;
}

/* For a target no call-site scan can cover (exported, called through a pointer or the
 * syscall table): its first instruction past the landing pad becomes `b` to an entry thunk,
 * which drops a signature paciasp already made and joins the trampoline. rd->orig becomes
 * a stub that re-signs, runs the moved instruction (a conditional branch as its inverse
 * over a `b` to the target) and branches back, so the wrapper's own call and every
 * pass-through skip the patch. The function's address, its kCFI hash and
 * the syscall table stay as they were. The module's words are written before the kernel's,
 * so a task stopped between paciasp and the patch resumes into a thunk already in place. */
static int nm_bl_entry(struct nm_rd *rd, unsigned int slot, struct nm_bl_rec *rec,
		       const char **why)
{
	unsigned long fn = rd->orig, at, to = 0, et = (unsigned long)&nm_bl_ethunks[4 * slot],
		      st = (unsigned long)&nm_bl_stubs[8 * slot];
	u32 first, moved, pac, inv = 0;
	unsigned long size;
	void **addr;
	u32 *orig, *p;
	int i;

	if (fn < nm_bl_stext || fn + 8 > nm_bl_etext) {
		*why = "it is not in kernel text";
		return -ERANGE;
	}
	first = le32_to_cpu(*(const __le32 *)fn);
	at = fn + (nm_bl_is_pad(first) ? 4 : 0);
	pac = first == NM_INSN_PACIASP || first == NM_INSN_PACIBSP ? first : 0;
	moved = le32_to_cpu(*(const __le32 *)at);
	if (!nm_bl_movable(moved) && !nm_bl_condbr(at, moved, &inv, &to)) {
		*why = "its first instruction cannot run from a stub";
		return -EINVAL;
	}
	size = nm_bl_fn_size(fn);
	if (!size || size > SZ_64K || fn + size > nm_bl_etext) {
		*why = "kallsyms has no size for it, so its body cannot be checked";
		return -ENOENT;
	}
	if (nm_bl_loops_to(fn, size, at)) {
		*why = "a branch in its body goes back to its first instructions";
		return -EINVAL;
	}
	if (abs((long)(et - at)) >= NM_BL_RANGE || abs((long)(at + 4 - (st + 16))) >= NM_BL_RANGE ||
	    (to && abs((long)(to - (st + 12))) >= NM_BL_RANGE)) {
		*why = "the module is out of branch range of its entry";
		return -ERANGE;
	}
	addr = kcalloc(6, sizeof(*addr) + 2 * sizeof(u32), GFP_KERNEL);
	if (!addr)
		return -ENOMEM;
	orig = (u32 *)(addr + 6);
	p = orig + 6;
	rec->addr = addr;
	rec->orig = orig;
	rec->patched = p;
	rec->n = 1;
	rec->fn = fn;
	addr[0] = (void *)at;
	orig[0] = moved;
	p[0] = nm_bl_branch(at, 0x14000000, et);
	addr[1] = (void *)et;
	p[1] = !pac ? NM_INSN_NOP : pac == NM_INSN_PACIASP ? NM_INSN_AUTIASP : NM_INSN_AUTIBSP;
	addr[2] = (void *)(st + 4);
	p[2] = pac ? pac : NM_INSN_NOP;
	addr[3] = (void *)(st + 8);
	addr[4] = (void *)(st + 12);
	addr[5] = (void *)(st + 16);
	if (to) {
		p[3] = inv;
		p[4] = nm_bl_branch(st + 12, 0x14000000, to);
		p[5] = nm_bl_branch(st + 16, 0x14000000, at + 4);
	} else {
		p[3] = moved;
		p[4] = nm_bl_branch(st + 12, 0x14000000, at + 4);
		p[5] = NM_INSN_NOP;
	}
	for (i = 1; i < 6; i++)
		orig[i] = le32_to_cpu(*(const __le32 *)addr[i]);
	return 1;
}

/* Writes insn[] over words that must still read old[]. One that changed since it was read
 * (a kprobe put there since, say) refuses the batch with nothing written: -EBUSY. A write
 * that fails part way puts back the ones before it; *left counts those it could not. */
static noinline __nocfi int nm_bl_patch(void **addr, const u32 *old, u32 *insn, int n,
					int *left)
{
	int rc = 0, i, k = 0;

	*left = 0;
	cpus_read_lock();
	if (nm_bl_text_mutex)
		mutex_lock(nm_bl_text_mutex);
	for (i = 0; i < n; i++) {
		u32 now = le32_to_cpu(*(const __le32 *)addr[i]);

		if (now != old[i]) {
			pr_warn("nomount: bl: %pS reads %08x where %08x was; nothing patched\n",
				addr[i], now, old[i]);
			rc = -EBUSY;
			goto out;
		}
	}
	rc = nm_bl_patch_fn(addr, insn, n);
	if (rc) {
		/* aarch64_insn_patch_text() stops at the first failing write and keeps the rest. */
		for (i = 0; i < n; i++)
			if (insn[i] != old[i] && le32_to_cpu(*(const __le32 *)addr[i]) == insn[i]) {
				nm_bl_undo_addr[k] = addr[i];
				nm_bl_undo_insn[k++] = old[i];
			}
		if (k && nm_bl_patch_fn(nm_bl_undo_addr, nm_bl_undo_insn, k))
			for (i = 0; i < k; i++)
				*left += le32_to_cpu(*(const __le32 *)nm_bl_undo_addr[i]) !=
					 nm_bl_undo_insn[i];
	}
out:
	if (nm_bl_text_mutex)
		mutex_unlock(nm_bl_text_mutex);
	cpus_read_unlock();
	return rc;
}

/* Puts orig[] back over every word that still reads patched[]. A word that reads neither
 * is someone else's now (a kprobe placed on it since keeps ours as its opcode and writes it
 * back when it goes): it is left. Returns how many are left. */
static noinline __nocfi int nm_bl_restore(void **addr, const u32 *patched, const u32 *orig,
					  int n)
{
	int i, k = 0, left = 0;

	cpus_read_lock();
	if (nm_bl_text_mutex)
		mutex_lock(nm_bl_text_mutex);
	for (i = 0; i < n; i++) {
		u32 now = le32_to_cpu(*(const __le32 *)addr[i]);

		if (now == patched[i] && now != orig[i]) {
			nm_bl_undo_addr[k] = addr[i];
			nm_bl_undo_insn[k++] = orig[i];
		} else if (now != orig[i]) {
			left++;
		}
	}
	if (k && nm_bl_patch_fn(nm_bl_undo_addr, nm_bl_undo_insn, k))
		for (i = 0; i < k; i++)
			left += le32_to_cpu(*(const __le32 *)nm_bl_undo_addr[i]) != nm_bl_undo_insn[i];
	if (nm_bl_text_mutex)
		mutex_unlock(nm_bl_text_mutex);
	cpus_read_unlock();
	return left;
}

static noinline __nocfi void nm_bl_quiesce(void)
{
	/* A task can be preempted between a restored call site and the branch out of the
	 * trampoline; only a tasks-RCU grace period proves none is left. */
	if (nm_bl_sync_tasks) {
		nm_bl_sync_tasks();
		return;
	}
	synchronize_rcu();
	msleep(100);
}

int nm_bl_arm(struct nm_rd *rd)
{
	struct nm_bl_rec rec = { .rd = rd };
	unsigned long thunk;
	const char *why;
	int slot, n, i, rc, left = 0;

	if (!nm_bl_mode)
		return -EOPNOTSUPP;
	mutex_lock(&nm_bl_lock);
	rc = nm_bl_init();
	if (rc)
		goto out;
	for (slot = 0; slot < NM_BL_SLOTS && nm_bl_slot[slot].rd; slot++)
		;
	if (slot == NM_BL_SLOTS) {
		rc = -ENOSPC;
		goto out;
	}
	thunk = (unsigned long)nm_bl_thunks + 8 * slot;
	n = nm_bl_scan(rd, thunk, &rec, &why);
	if (n < 0 && n != -ENOMEM && rd->entry) {
		const char *site_why = why;

		why = NULL;
		n = nm_bl_entry(rd, slot, &rec, &why);
		if (n < 0 && why) {
			nm_say("nomount: bl: %s stays a kprobe: %s; entry: %s\n", rd->sym, site_why, why);
			rc = n;
			goto out;
		}
	}
	if (n < 0) {
		nm_say("nomount: bl: %s stays a kprobe: %s\n", rd->sym, why ? why : "no memory");
		rc = n;
		goto out;
	}
	if (nm_bl_mode == 2) {
		if (rec.fn) {
			nm_say("nomount: bl: %s would patch its entry (%08x at %pS, dry run, kprobe kept)\n",
			       rd->sym, rec.orig[0], rec.addr[0]);
		} else {
			for (i = 0; i < n; i++)
				nm_say("nomount: bl: %s site %pS\n", rd->sym, rec.addr[i]);
			nm_say("nomount: bl: %s would patch %d sites (dry run, kprobe kept)\n", rd->sym, n);
		}
		kfree(rec.addr);
		rc = -EAGAIN;
		goto out;
	}
	if (!rec.fn)
		for (i = 0; i < n; i++)
			rec.patched[i] = nm_bl_branch((unsigned long)rec.addr[i], rec.orig[i], thunk);
	nm_bl_slot[slot] = rec;
	if (rec.fn) {
		rc = nm_bl_patch(rec.addr + 1, rec.orig + 1, rec.patched + 1, 5, &left);
		if (!rc) {
			WRITE_ONCE(rd->orig, (unsigned long)&nm_bl_stubs[8 * slot]);
			rc = nm_bl_patch(rec.addr, rec.orig, rec.patched, 1, &left);
		}
	} else {
		rc = nm_bl_patch(rec.addr, rec.orig, rec.patched, n, &left);
	}
	if (rc && left && !rec.fn) {
		/* Call sites still branch to the thunk, which reads this slot: both stay, and the
		 * caller owns them as bl so disarm can put them back. */
		__module_get(THIS_MODULE);
		rd->bl_slot = slot;
		pr_err("nomount: bl: patching %s failed (%d) and %d call sites could not be put back; they stay redirected and the module stays loaded\n",
		       rd->sym, rc, left);
		rc = left;
		goto out;
	}
	if (rc) {
		/* A write that went through before the failure was live until undone. */
		if (rc != -EBUSY)
			nm_bl_quiesce();
		nm_bl_slot[slot] = (struct nm_bl_rec){ 0 };
		if (rec.fn)
			rd->orig = rec.fn;
		kfree(rec.addr);
		pr_warn("nomount: bl: patching %s failed (%d); it stays a kprobe\n", rd->sym, rc);
		goto out;
	}
	rd->bl_slot = slot;
	if (rec.fn)
		nm_say("nomount: bl: %s redirected at its entry (%pS)\n", rd->sym, rec.addr[0]);
	else
		nm_say("nomount: bl: %s redirected at %d call sites\n", rd->sym, n);
out:
	mutex_unlock(&nm_bl_lock);
	return rc;
}

void nm_bl_disarm(struct nm_rd *rd)
{
	struct nm_bl_rec *rec;

	mutex_lock(&nm_bl_lock);
	rec = &nm_bl_slot[rd->bl_slot];
	if (rec->rd == rd) {
		int left = nm_bl_restore(rec->addr, rec->patched, rec->orig, rec->n);

		/* A word left still enters this module, so its text must stay. A live module keeps
		 * a reference and the slot the thunk reads. module_exit cannot refuse the unload,
		 * so there it waits for the word to come back, then puts it back. */
		if (left && module_is_live(THIS_MODULE)) {
			__module_get(THIS_MODULE);
			pr_err("nomount: bl: %d words of %s could not be put back; the module stays loaded\n",
			       left, rd->sym);
			goto out;
		}
		if (left)
			pr_err("nomount: bl: %d words of %s are held by someone else; unloading waits until they are put back\n",
			       left, rd->sym);
		while (left) {
			msleep(1000);
			left = nm_bl_restore(rec->addr, rec->patched, rec->orig, rec->n);
		}
		nm_bl_quiesce();
		if (rec->fn)
			rd->orig = rec->fn;
		kfree(rec->addr);
		*rec = (struct nm_bl_rec){ 0 };
	}
out:
	mutex_unlock(&nm_bl_lock);
}
