/* The readers _pathhide closes in-tree beyond /proc/<pid>/maps, reproduced
 * out-of-tree.
 *
 * Dropping a mapping's line out of /proc/<pid>/maps is not the whole job. The
 * mapping is still there, so the same gap is readable three more ways, and
 * in-tree patches all three: pagemap_pmd_range() reports the vma as a hole,
 * pagemap_scan_test_walk() skips it, and do_mincore() answers -ENOMEM. A
 * module cannot edit any of those call sites, so each becomes a probe here.
 *
 * pathhide_match_file() already gates itself on an empty rule table, so there
 * is nothing to test before calling it. Two of the three guards run with
 * mmap_read_lock already held by the page walker and read one vma the kernel
 * has handed them, which is why they can afford to call it at all - see the
 * note on the accounting guard below for where that stops being true.
 *
 * __arm64_sys_mincore() rather than do_mincore(): do_mincore() is inlined into
 * the syscall on every kernel this module is built for, so there is nothing to
 * probe. The syscall is redirected into nm_ph_mincore_rd(), which runs in the
 * caller's context: it finds the first hidden page in the range, lets the
 * syscall fill the vector up to it and answers -ENOMEM, which is where
 * do_mincore() stops in tree.
 *
 * pagemap_pmd_range() is the one with no precedent in this module, because it
 * is the only guard that has to make a compiled-in function return early
 * rather than correct what it returned. add_to_pagemap() is inlined, so the
 * entries cannot be rewritten as they are emitted. What works instead is the
 * mechanism arm64 already has for exactly this shape: a pre-handler puts a
 * return value in x0, points pc at x30 and returns non-zero. That is
 * override_function_with_return() in arch/arm64/lib/error-inject.c verbatim,
 * and kprobe_breakpoint_handler() states the contract in a comment - a
 * pre-handler returning non-zero "will modify the execution path and not need
 * to single-step", after which it resets the current kprobe and resumes at the
 * modified pc. It holds on the BRK path and on the ftrace path too, because
 * arm64's `mov x9, x30` prologue means ftrace saves the original LR into
 * regs->regs[30], which is why the upstream helper reads it from there.
 *
 * The value left in x0 is the kernel's own pagemap_pte_hole() result, resolved
 * through kallsyms and called from a __nocfi trampoline, so the entries a
 * hidden vma emits are the ones the kernel would emit for a real hole rather
 * than a reimplementation of them. If that symbol is not resolvable the guard
 * does not arm, because a pagemap guard that emits some real entries is worse
 * than one that declares itself absent.
 *
 * Hugetlb is not covered, and neither is it in tree: pagemap_ops also carries
 * .hugetlb_entry, and the in-tree patch touches only .pmd_entry. A hidden file
 * mapped from hugetlbfs still reports its pages through that arm in both
 * builds.
 *
 * The accounting guard is NOT here, and cannot be. In tree, task_mem() and
 * task_statm() subtract pathhide_hidden_vm_pages(mm), which walks every vma in
 * the mm and renders d_path() for each distinct mapped file. That is fine in a
 * function running in process context. It is not fine in a kprobe handler: on
 * arm64 one is reached through el1_dbg(), which calls ct_nmi_enter() and never
 * restores DAIF_PROCCTX, so the handler runs with interrupts disabled in
 * RCU-NMI context, and kprobes_save_local_irqflag() is called from
 * setup_singlestep() only afterwards. A few thousand vmas with a few hundred
 * d_path() renders is a few hundred microseconds with interrupts off, on every
 * read of /proc/<pid>/status and /proc/<pid>/statm, which are read constantly.
 * That is a latency bug wearing a cloak's clothes, and a cached or bounded
 * version that corrects some reads and not others is a louder signal than no
 * guard at all. pathhide_hidden_vm_pages() is therefore compiled in with no
 * caller, waiting for a mechanism that lands in process context: either an
 * ftrace redirect on the two functions, whose replacement runs in the original
 * caller's context where sleeping is allowed, or a per-mm count maintained as
 * vmas come and go so the read path is O(1). Until one of those exists, an LKM
 * user's VmSize still counts what their maps does not.
 */
#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/errno.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/limits.h>
#include <linux/percpu.h>
#include <linux/string.h>

#include "nm_hide.h"

/* pathhide.c is derived from the in-tree file, which targets
 * 5.10 and newer, and 5.10 is where this builds from.
 *
 * Below it, three separate things break. linux/pagewalk.h does not exist until
 * 5.4, the page-walk interface having been split out of linux/mm.h. The
 * vendored pathhide.c calls mmap_read_lock_killable(), upstream in 5.8 and
 * backported into Android's 5.4. And pagemap_pte_hole() only grew its `depth`
 * argument around 5.7 - before that it takes three arguments, so the call in
 * nm_ph_hole() would put walk in the wrong register and hand the kernel a
 * garbage pointer. That last one compiles cleanly either way, because the
 * symbol arrives from kallsyms through a prototype of our own, which is what
 * makes it worth gating on rather than discovering.
 *
 * In tree there is no pagemap patch below 5.10 for the same reason, and no
 * module the Suite ships targets anything older - the kmi-modules matrix
 * starts at android12-5.10. 4.9/4.14/4.19/5.4 exist in the compile gate only.
 * Editing pathhide.c to paper over any of this is not an option, so
 * below 5.10 the guards are not built: the Makefile drops pathhide.o and this
 * file compiles to the four stubs the engine and nomount_lkm.c need.
 */
#define NM_PH_SUPPORTED (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0))

#if !NM_PH_SUPPORTED

int nm_pathhide_ctl_fwd(const char *buf, size_t count)
{
	return -ENOSYS;
}

int nm_pathhide_get_rule_fwd(int idx, char *out, size_t outsz)
{
	return -ENOSYS;
}

/* -EOPNOTSUPP, not 0. NM_GUARD reads 0 as "armed": it printed
 * `guard pathhide armed` for this build and counted it toward nm_guard_ok, so nm_guard_ok == nm_guard_n and the short-count warning never
 * fired either. Both channels claimed a complete cloak on a kernel where not one line
 * of pathhide.c is compiled. The macro has a third state for this now: counted apart
 * from both armed and OFF, and reported through nm_say() rather than pr_warn() -- a
 * guard that CANNOT exist on this KMI is expected, not a failure, and a loud line here
 * would name the module in the ring buffer on every boot of every pre-5.10 hiding
 * build, which is the leak 20118c8 closed.
 *
 * It prints nothing of its own: NM_GUARD names the guard and the state, and a second
 * line explaining WHY would be prose for lkm-ondevice.sh's dmesg filter to key on. The
 * reason is the comment at the top of this file -- the page-walk and mmap-lock
 * interfaces pathhide.c is written against do not exist before 5.10. */
int nm_pathhide_probes_init(void)
{
	return -EOPNOTSUPP;
}

void nm_pathhide_probes_exit(void)
{
}

#else

#include <linux/pagewalk.h>

/* __nocfi exists only where CFI_CLANG does. On a kernel without it there is no
 * indirect-call check to suppress, so the attribute is simply not needed. */
#ifndef __nocfi
#define __nocfi
#endif

#include <asm/ptrace.h>

#include <linux/uaccess.h>

#include "nm_oot.h"
#include "nm_redirect.h"
#include "pathhide.h"
#include "nm_pathhide_probes.h"

#ifndef untagged_addr
#define untagged_addr(addr)	(addr)
#endif

/* nomount.c tests these as pointers (`if (!pathhide_ctl)`) because in-tree they
 * are weak symbols. Handing it the function directly would make that test a
 * constant and trip -Waddress under CONFIG_WERROR, so the engine is given a
 * pointer to a forwarder and the engine source stays untouched. */
int nm_pathhide_ctl_fwd(const char *buf, size_t count)
{
	return pathhide_ctl(buf, count);
}

int nm_pathhide_get_rule_fwd(int idx, char *out, size_t outsz)
{
	return pathhide_get_rule(idx, out, outsz);
}

static bool nm_ph_vma_hidden(struct vm_area_struct *vma)
{
	return vma && vma->vm_file && pathhide_match_file(vma->vm_file);
}

static bool nm_ph_gate(struct pt_regs *regs)
{
	return pathhide_active();
}

/* First hidden address in the mapped prefix of [start, end). A gap ends the walk:
 * the syscall stops there with -ENOMEM on its own. One render per file, not per vma. */
static bool nm_ph_mincore_cut(unsigned long start, unsigned long end, unsigned long *cut)
{
	struct mm_struct *mm = current->mm;
	struct file *last = NULL;
	bool last_hidden = false, hit = false;
	unsigned long addr = start;

	mmap_read_lock(mm);
	while (addr < end) {
		struct vm_area_struct *vma = find_vma(mm, addr);

		if (!vma || vma->vm_start > addr)
			break;
		if (vma->vm_file && vma->vm_file != last) {
			last = vma->vm_file;
			last_hidden = pathhide_match_file(last);
		}
		if (vma->vm_file && last_hidden) {
			*cut = addr;
			hit = true;
			break;
		}
		addr = vma->vm_end;
	}
	mmap_read_unlock(mm);
	return hit;
}

static struct nm_rd nm_ph_rd_mincore;

/* Arguments the syscall refuses go straight through, so its own errors keep their order.
 * Otherwise the syscall runs over the visible prefix only and a hidden vma answers -ENOMEM
 * with the vector untouched from there on. */
static long nm_ph_mincore_rd(const struct pt_regs *args)
{
	unsigned long start = untagged_addr(args->regs[0]), len = args->regs[1];
	unsigned long pages = (len >> PAGE_SHIFT) + (offset_in_page(len) != 0);
	unsigned long fn = nm_ph_rd_mincore.orig, cut;
	struct pt_regs r;
	long ret;

	if ((start & ~PAGE_MASK) || !len || !access_ok((void __user *)start, len) ||
	    !access_ok((void __user *)args->regs[2], pages) ||
	    !nm_ph_mincore_cut(start, start + (pages << PAGE_SHIFT), &cut)) {
		ret = (long)nm_rd_call(fn, (unsigned long)args, 0, 0, 0, 0);
	} else if (cut == start) {
		ret = -ENOMEM;
	} else {
		r = *args;
		r.regs[1] = cut - start;
		ret = (long)nm_rd_call(fn, (unsigned long)&r, 0, 0, 0, 0);
		if (!ret)
			ret = -ENOMEM;
	}
	nm_rd_leave();
	return ret;
}

static struct nm_rd nm_ph_rd_mincore = {
	.sym = "__arm64_sys_mincore", .wrapper = nm_ph_mincore_rd, .gate = nm_ph_gate,
};

/* pagemap_scan_test_walk(start, end, walk): in tree the check returns 1 (skip the vma)
 * before anything else runs, so an entry override is the same thing. */
static int nm_ph_scan_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct mm_walk *walk = (struct mm_walk *)regs->regs[2];

	if (!walk || !nm_ph_vma_hidden(walk->vma))
		return 0;

	nm_kp_return(regs, 1);
	return 1;
}

static int (*nm_ph_pte_hole)(unsigned long start, unsigned long end, int depth,
			     struct mm_walk *walk);

/* Resolved through kallsyms, so the call is indirect and kCFI would check it
 * against a type id this module never emitted. __nocfi drops the check on this
 * one call rather than on the file. */
static noinline __nocfi int nm_ph_hole(unsigned long start, unsigned long end,
				       struct mm_walk *walk)
{
	return nm_ph_pte_hole(start, end, -1, walk);
}

/* pagemap_pmd_range(pmdp, addr, end, walk): addr in x1, end in x2, walk in x3. */
static int nm_ph_pmd_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long addr = regs->regs[1];
	unsigned long end = regs->regs[2];
	struct mm_walk *walk = (struct mm_walk *)regs->regs[3];

	if (!walk || !nm_ph_vma_hidden(walk->vma))
		return 0;

	nm_kp_return(regs, (unsigned long)(long)nm_ph_hole(addr, end, walk));
	return 1;
}

/* The maps line itself.
 *
 * Dropping the derived readers above is pointless on its own: in tree the
 * mapping's line never appears in the first place, because show_map(),
 * show_smap() and show_numa_map() each `return 0` for a hidden vma before
 * emitting anything. Measured on CPH2745 with only the three guards above
 * armed: a file under /data/adb read as a hole in pagemap and -ENOMEM to
 * mincore while its path was still right there in /proc/self/maps - the loud
 * surface open and the quiet ones closed, which is the wrong way round.
 *
 * All three have the same shape - (struct seq_file *m, void *v) returning int,
 * with the vma in x1 - so one handler covers them, and it is the same early
 * return the pagemap arm uses: 0 into x0, pc to x30, return non-zero. Their
 * addresses are taken by a seq_operations, so none of them can be inlined away.
 *
 * Not covered, because neither is a plain early return: show_smaps_rollup(),
 * which `continue`s inside its own vma loop, and query_matching_vma(), which
 * jumps to its skip label. The PROCMAP_QUERY ioctl and smaps_rollup therefore
 * still see a hidden mapping in this build. /proc/<pid>/map_files is untouched
 * too - in tree that is three edits in fs/proc/base.c.
 */
static int nm_ph_show_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];

	if (!nm_ph_vma_hidden(vma))
		return 0;

	nm_kp_return(regs, 0);
	return 1;
}

static struct kprobe nm_ph_kp[] = {
	{ .symbol_name = "show_map",      .pre_handler = nm_ph_show_pre },
	{ .symbol_name = "show_smap",     .pre_handler = nm_ph_show_pre },
	{ .symbol_name = "show_numa_map", .pre_handler = nm_ph_show_pre },
	{ .symbol_name = "pagemap_scan_test_walk", .pre_handler = nm_ph_scan_pre },
};

static const char * const nm_ph_kp_surface[] = {
	"a hidden mapping still has its line in /proc/<pid>/maps",
	"a hidden mapping still has its line in /proc/<pid>/smaps",
	"a hidden mapping still has its line in /proc/<pid>/numa_maps",
	"a hidden mapping is still reported by the PAGEMAP_SCAN ioctl",
};

static bool nm_ph_kp_armed[ARRAY_SIZE(nm_ph_kp)];

/* /proc/<pid>/map_files, which is what makes hiding the maps line honest.
 *
 * Measured on CPH2745 with the maps arm above but nothing here: adbd read
 * maps=0 map_files=3, zygiskd64 read maps=0 map_files=6. Every process that
 * maps something under a rule had maps deny what map_files listed. A cloak
 * whose two views contradict each other is a worse signal than the leak it
 * replaced - the in-tree comment in pathhide.c makes exactly this point about
 * impossible values, and in tree the maps hunk and the three fs/proc/base.c
 * hunks land in the same change for this reason.
 *
 * map_files_get_link(dentry, path[, task]) is where the symlink's target is resolved:
 * it fills the caller's struct path from the vma's file and returns 0. It is
 * redirected, so the wrapper releases a hidden path in the caller's context and
 * answers -ENOENT.
 *
 * It needs a path-based test rather than pathhide_match_file(), which takes a
 * struct file. pathhide.c exports the renderer itself as pathhide_match_path(),
 * so both arms match the same string with the same loop.
 *
 * One difference the shared matcher cannot remove: show_map_vma() renders
 * file_user_path(), while map_files_get_link() fills its path from
 * vma->vm_file->f_path. For a FMODE_BACKING mapping - an overlayfs one - those
 * are genuinely different paths in the kernel, before any rule is consulted. The
 * rules this cloak carries name /data/adb, which is f2fs and never overlayed, so
 * the two agree in practice; they are not guaranteed to agree in principle.
 *
 * What this does NOT do: the entries themselves still exist, named by address
 * range, because readdir emits them through proc_fill_cache() with no per-entry
 * hook to fail. So an address present in map_files and absent from maps is
 * still visible; the path behind it is not.
 */
static struct nm_rd nm_ph_rd_link;

/* task: the third argument on 5.10.272, 6.1.182, 6.12.97 and later; ignored where absent. */
static int nm_ph_link_rd(struct dentry *dentry, struct path *path, struct task_struct *task)
{
	int r = (int)nm_rd_call(nm_ph_rd_link.orig, (unsigned long)dentry,
				(unsigned long)path, (unsigned long)task, 0, 0);

	if (!r && pathhide_match_path(path)) {
		path_put(path);
		path->dentry = NULL;
		path->mnt = NULL;
		r = -ENOENT;
	}
	nm_rd_leave();
	return r;
}

static struct nm_rd nm_ph_rd_link = {
	.sym = "map_files_get_link", .wrapper = nm_ph_link_rd, .gate = nm_ph_gate,
};

static struct nm_rd * const nm_ph_rds[] = { &nm_ph_rd_mincore, &nm_ph_rd_link };

static const char * const nm_ph_rd_surface[] = {
	"a hidden mapping still answers mincore() instead of reporting nothing mapped",
	"/proc/<pid>/map_files still resolves a hidden mapping to its path",
};

static struct kprobe nm_ph_kp_pmd = {
	.symbol_name = "pagemap_pmd_range",
	.pre_handler = nm_ph_pmd_pre,
};

static bool nm_ph_pmd_armed;

static void nm_ph_arm_pagemap(void)
{
	int rc;

	nm_ph_pte_hole = (void *)nm_oot_lookup_opt("pagemap_pte_hole");
	if (!nm_ph_pte_hole) {
		pr_warn("nomount: pathhide guard: pagemap_pte_hole is not in "
			"kallsyms. A hidden mapping is still readable through "
			"/proc/<pid>/pagemap.\n");
		return;
	}

	rc = register_kprobe(&nm_ph_kp_pmd);
	if (rc) {
		pr_warn("nomount: pathhide guard: cannot probe pagemap_pmd_range "
			"(%d). A hidden mapping is still readable through "
			"/proc/<pid>/pagemap.\n", rc);
		nm_ph_pte_hole = NULL;
		return;
	}
	nm_ph_pmd_armed = true;
}

/* Every surface this build could close, including the one it cannot: the
 * accounting arm has no mechanism here, so it is counted and never armed. */
/* Surfaces a KMI may legitimately not have. Their absence gets nm_say(), silent on a hiding
 * build, not a line naming the module on every boot. */
static bool nm_ph_optional(const char *sym)
{
	if (!strcmp(sym, "show_numa_map"))
		return !IS_ENABLED(CONFIG_NUMA);
	if (!strcmp(sym, "pagemap_scan_test_walk"))
		return LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0);
	return false;
}

#define NM_PH_SURFACES \
	(ARRAY_SIZE(nm_ph_kp) + ARRAY_SIZE(nm_ph_rds) + 2)

int nm_pathhide_probes_init(void)
{
	size_t i;
	int armed = 0;

	for (i = 0; i < ARRAY_SIZE(nm_ph_rds); i++) {
		int rc = nm_rd_init();

		if (!rc)
			rc = nm_rd_arm(nm_ph_rds[i]);
		if (rc) {
			pr_warn("nomount: pathhide guard: cannot redirect %s (%d). %s.\n",
				nm_ph_rds[i]->sym, rc, nm_ph_rd_surface[i]);
			continue;
		}
		armed++;
	}

	for (i = 0; i < ARRAY_SIZE(nm_ph_kp); i++) {
		int rc = register_kprobe(&nm_ph_kp[i]);

		if (rc) {
			nm_ph_kp_armed[i] = false;
			if (nm_ph_optional(nm_ph_kp[i].symbol_name))
				nm_say("nomount: pathhide guard: %s absent on this kernel (%d)\n",
				       nm_ph_kp[i].symbol_name, rc);
			else
				pr_warn("nomount: pathhide guard: cannot probe %s (%d). %s.\n",
					nm_ph_kp[i].symbol_name, rc, nm_ph_kp_surface[i]);
			continue;
		}
		nm_ph_kp_armed[i] = true;
		armed++;
	}

	nm_ph_arm_pagemap();
	if (nm_ph_pmd_armed)
		armed++;

	if (!armed) {
		pr_warn("nomount: pathhide guards off: the maps cloak has no "
			"companion call sites on this kernel.\n");
		return -ENOENT;
	}

	/* The count is deliberately out of a total that includes the arm this
	 * build does not have, so the line reads as short rather than complete. */
	nm_say("nomount: pathhide guards active (%d/%zu surfaces, accounting unavailable)\n",
		armed, (size_t)NM_PH_SURFACES);
	return 0;
}

void nm_pathhide_probes_exit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nm_ph_rds); i++)
		nm_rd_disarm(nm_ph_rds[i]);
	for (i = 0; i < ARRAY_SIZE(nm_ph_kp); i++) {
		if (!nm_ph_kp_armed[i])
			continue;
		nm_ph_kp_armed[i] = false;
		unregister_kprobe(&nm_ph_kp[i]);
	}

	if (nm_ph_pmd_armed) {
		nm_ph_pmd_armed = false;
		unregister_kprobe(&nm_ph_kp_pmd);
	}
	nm_ph_pte_hole = NULL;
}

#endif /* NM_PH_SUPPORTED */
