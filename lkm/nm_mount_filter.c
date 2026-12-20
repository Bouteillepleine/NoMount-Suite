/* The mount table is the one surface the engine cannot reach from inode ops.
 * The engine hides FILES; a mount record is a line the VFS prints about a
 * superblock, and no dentry or inode operation is consulted to produce it.
 *
 * The record that matters is the single real mount a mountless posture keeps:
 * a hook framework's dex2oat/app_process bind, whose root renders in mountinfo
 * field 4 as /adb/modules/<id>/... . absorb declines that one by design,
 * because dropping it breaks dexopt. An app forked from the app zygote never
 * sees it -- that namespace has it unmounted -- but Android 17's zygote_next
 * isolated path runs in a COPY of init's namespace, which still carries it, so
 * a single isolated read of /proc/self/mountinfo names the module that owns the
 * bind.
 *
 * In-tree this is a guard patched into the three show handlers of
 * fs/proc_namespace.c. Out-of-tree there is nothing to patch, so a kprobe on each
 * handler's entry returns SEQ_SKIP for a hidden record before it prints anything
 * (x0 set, pc to x30), the same early return the in-tree guard makes. seq_file
 * documents "returning SEQ_SKIP means discard this element and move on", so a
 * record erased this way is byte-identical to one the in-tree guard skipped. No
 * kretprobe instance is held, so no number of concurrent readers turns it off.
 *
 * The decision is taken at entry, where the arguments are live: x0 is the seq_file, x1 the vfsmount. The
 * uid gate is tested first so an unblocked reader costs one comparison and
 * never renders a path -- that matters, because these handlers run once per
 * mount per read, and a mount table is a couple of hundred lines. That ordering
 * now lives inside ghost_hidden_mount() in ghost.c (both uid gates before
 * dentry_path_raw), not in this file; it is still the contract.
 *
 * Failure is partial, not fatal. A kernel that inlines or renames a handler
 * loses that one surface and says so; the others stay armed. A kernel built
 * without kprobes loses the filter entirely and says that too, because a
 * silently absent cloak reads as a pass.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/dcache.h>
#include <linux/seq_file.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/err.h>
#include <linux/fs_struct.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/uaccess.h>

#include "nm_hide.h"
#include "nm_mount_filter.h"
#include "nm_oot.h"
#include "nm_redirect.h"
#include "nm_engine.h"
#include "nm_ghost_probes.h"
#include "ghost.h"

/* ghost_hidden_mount(), not a second copy of the matcher here.
 *
 * There used to be an nm_mf_module_rooted() wrapping a local helper, testing the two
 * hardcoded spellings and nothing else. ghost_hidden_mount() already has that predicate
 * AND consults the live ghost rule table, which is the documented mechanism for adding a
 * further bind root at runtime without a kernel change -- so a root an operator put in
 * ghostpaths landed in the engine's table and this handler never looked, leaving the
 * mount record visible while the Suite reported the rule as programmed.
 *
 * The audience does not change, which is the only reason this is a safe swap. The gates
 * read differently -- nm_uid_blocked(current) here, ghost_uid_hidden(uid) there -- but
 * ghost_uid_hidden() opens with `if (nm_uid_blocked) return nm_uid_blocked(uid);`, and
 * under #ifdef MODULE ghost.c's nm_uid_blocked_ptr makes nm_uid_blocked a const pointer
 * to the engine's strong symbol, non-NULL by construction in this build. In the .ko the
 * two ARE the same predicate.
 *
 * Two things improve as a side effect: the path renders into ghost's per-cpu PATH_MAX
 * buffer instead of a 256-byte stack buffer, so fewer long paths fail open, and a
 * probe handler stops putting 256 bytes on the stack. Context is unchanged:
 * get_cpu_ptr() disables preemption where it is already disabled, dentry_path_raw()
 * takes a seqlock, and the table read is under rcu_read_lock(). No sleeping lock.
 *
 * NOTE on what is verifiable from this repository: ghost_hidden_mount() has no caller
 * outside this file -- hookless/patches/nomount_kernel_integration.patch does not reference it
 * and does not patch show_mountinfo. The in-tree guard lives in the kernel-side _ghost
 * patch set, which is not in this tree, so whether IT calls this predicate cannot be
 * checked from here. Either way this handler should.
 */
static int nm_mf_show_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!ghost_hidden_mount((struct vfsmount *)regs->regs[1]))
		return 0;
	nm_kp_return(regs, (unsigned long)SEQ_SKIP);
	return 1;
}

/* statmount(2) and listmount(2), 6.8 and newer, do not go anywhere near the three
 * handlers above: they walk the namespace's mount rbtree and format in kernel code.
 * tests/statmount-check.sh on the device and statmount_hidden in the qemu smoke are
 * the acceptance tests.
 *
 * This used to be one probe on is_path_reachable(), and it never fired. LTO inlines
 * that function into both syscalls: on CPH2747's stock 6.12.69 and on the GKI 6.12.74
 * the smoke boots, the only bl to the out-of-line copy is from get_dominating_id() in
 * fs/pnode.c. The probe armed on a copy neither syscall calls, so a hide-listed uid
 * got the module bind from listmount and its root from statmount while its mountinfo
 * hid it: two views that disagree.
 *
 * What the inlined code still calls out of line, on both kernels:
 *
 *  - security_sb_statfs(mnt_root), once per call, right after the reachability test.
 *    statmount() asks it about the mount it was given, listmount() about the parent
 *    it lists under. A hidden root answers -ENOENT, which is what an id that never
 *    existed answers from lookup_mnt_in_ns(). So an app sweeping the ids listmount did
 *    not return finds nothing to tell the hidden one from an unused one. Forcing the
 *    reachability test false gave -EPERM instead, a hole as telling as the record.
 *
 *  - is_subdir(), the tail of the inlined is_path_reachable(r, r->mnt.mnt_root, &orig)
 *    in listmount's loop. Its arguments are the walk's result, a mountpoint dentry
 *    shared by every mount in that subtree, not r. r is live in a callee-saved
 *    register, since the loop reads r->mnt_id_unique and rb_next(&r->mnt_node) after
 *    the call: x28 on both kernels. Rather than trust one register, x19-x28 are each
 *    tried as a struct mount, accepted only if its vfsmount is consistent
 *    (mnt_root->d_sb == mnt_sb) and its parent walk passes through x0, the dentry this
 *    call is testing. Returning false makes listmount `continue`, so the id is gone.
 *
 *    The other is_subdir() call in listmount is the parent check, before
 *    security_sb_statfs(). Forcing it false would answer -EPERM to a hidden parent id
 *    where the statfs arm answers -ENOENT, so only call sites after the statfs one
 *    act. Init reads that order from the code; where it cannot, every site acts and
 *    that -EPERM stays, with a warning.
 *
 *  - Where is_path_reachable() is still out of line and listmount calls it, the same
 *    rule applies at its loop site, with r in x0.
 *
 * Every arm acts only when its return address is inside listmount or statmount, so
 * the many other callers of is_subdir() and security_sb_statfs() pay a trap and two
 * compares. The decision is ghost_hidden_mount() or ghost_hidden_root(), the
 * predicate the mountinfo handlers use, so the views agree by construction.
 *
 * Unlike the rest of this file, the loop arm needs one private layout: the head of
 * struct mount in fs/mount.h. Those four members have been first, in this order,
 * since 3.3, and both disassemblies read them at +0x10, +0x18 and +0x20. Init checks
 * them against the caller's root mount before arming. */
struct nm_mf_mount {
	struct hlist_node mnt_hash;
	struct nm_mf_mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
};

#define NM_MF_HOSTS 6
#define NM_MF_SITES 8

static unsigned long nm_mf_host[NM_MF_HOSTS][2];
static int nm_mf_nhost;
static unsigned long nm_mf_loop[NM_MF_SITES];
static int nm_mf_nloop;

static bool nm_mf_in_host(unsigned long ra)
{
	int i;

	for (i = 0; i < nm_mf_nhost; i++)
		if (ra - nm_mf_host[i][0] < nm_mf_host[i][1])
			return true;
	return false;
}

static bool nm_mf_in_loop(unsigned long ra)
{
	int i;

	for (i = 0; i < nm_mf_nloop; i++)
		if (ra == nm_mf_loop[i])
			return true;
	return false;
}

static int nm_mf_statfs_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!nm_mf_in_host(regs->regs[30]) ||
	    !ghost_hidden_root((struct dentry *)regs->regs[0]))
		return 0;
	nm_kp_return(regs, (unsigned long)-ENOENT);
	return 1;
}

/* Is v a struct mount with a consistent vfsmount? Its superblock comes back. */
static bool nm_mf_mount_ok(unsigned long v, struct super_block **sbp)
{
#ifdef get_kernel_nofault
	struct nm_mf_mount *m = (struct nm_mf_mount *)v;
	struct super_block *sb, *dsb;
	struct dentry *root;

	if ((long)v >= 0 || (v & 7) ||
	    get_kernel_nofault(root, &m->mnt.mnt_root) ||
	    get_kernel_nofault(sb, &m->mnt.mnt_sb) || (long)root >= 0 || !sb ||
	    get_kernel_nofault(dsb, &root->d_sb) || dsb != sb)
		return false;
	if (sbp)
		*sbp = sb;
	return true;
#else
	return false;
#endif
}

/* Is v the struct mount whose reachability walk reached d? The walk is
 * is_path_reachable()'s: the mount's root, then each mountpoint on the way up. */
static bool nm_mf_mount_at(unsigned long v, struct dentry *d)
{
#ifdef get_kernel_nofault
	struct nm_mf_mount *m = (struct nm_mf_mount *)v, *up;
	struct dentry *dent;
	int i;

	if (!nm_mf_mount_ok(v, NULL) || get_kernel_nofault(dent, &m->mnt.mnt_root))
		return false;
	for (i = 0; i < 64; i++) {
		if (dent == d)
			return true;
		if (get_kernel_nofault(up, &m->mnt_parent) || up == m || (long)up >= 0 ||
		    get_kernel_nofault(dent, &m->mnt_mountpoint))
			return false;
		m = up;
	}
#endif
	return false;
}

static int nm_mf_subdir_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct dentry *d = (struct dentry *)regs->regs[0];
	int r;

	if (!nm_mf_in_loop(regs->regs[30]))
		return 0;
	for (r = 19; r <= 28; r++) {
		unsigned long v = regs->regs[r];

		if (nm_mf_mount_at(v, d) &&
		    ghost_hidden_mount(&((struct nm_mf_mount *)v)->mnt)) {
			nm_kp_return(regs, 0);
			return 1;
		}
	}
	return 0;
}

/* bool, so w0; writing x0 clears it. */
static int nm_mf_reach_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long v = regs->regs[0];

	if (!nm_mf_in_loop(regs->regs[30]) ||
	    !nm_mf_mount_at(v, (struct dentry *)regs->regs[1]) ||
	    !ghost_hidden_mount(&((struct nm_mf_mount *)v)->mnt))
		return 0;
	nm_kp_return(regs, 0);
	return 1;
}

/* One probe per mount-table surface. mountinfo is the one that carries the
 * root field and so the one an oracle actually reads; mounts and mountstats are
 * covered so the three cannot be played against each other. */
static struct kprobe nm_mf_kp[] = {
	{ .symbol_name = "show_mountinfo",     .pre_handler = nm_mf_show_pre },
	{ .symbol_name = "show_vfsmnt",        .pre_handler = nm_mf_show_pre },
	{ .symbol_name = "show_vfsstat",       .pre_handler = nm_mf_show_pre },
	{ .symbol_name = "security_sb_statfs", .pre_handler = nm_mf_statfs_pre },
	{ .symbol_name = "is_subdir",          .pre_handler = nm_mf_subdir_pre },
	{ .symbol_name = "is_path_reachable",  .pre_handler = nm_mf_reach_pre },
};

#define NM_MF_STATFS 3
#define NM_MF_SUBDIR 4
#define NM_MF_REACH  5

static const char * const nm_mf_surface[] = {
	"/proc/<pid>/mountinfo keeps naming the module that owns a bind",
	"/proc/<pid>/mounts keeps listing a module-rooted bind",
	"/proc/<pid>/mountstats keeps listing a module-rooted bind",
	"statmount(2) keeps handing over a module-rooted bind",
	"listmount(2) keeps listing a module-rooted bind",
	"listmount(2) keeps listing a module-rooted bind",
};

static bool nm_mf_armed[ARRAY_SIZE(nm_mf_kp)];

/* The head of struct mount, checked on the caller's root mount: its vfsmount is
 * consistent, and its parent is either itself, with its mountpoint its own root (a
 * namespace root), or another consistent mount whose superblock holds the mountpoint. */
static bool nm_mf_layout_ok(void)
{
	bool ok = false;
#ifdef get_kernel_nofault
	struct nm_mf_mount *m, *up;
	struct super_block *sb, *dsb;
	struct dentry *mp;
	struct path root;

	get_fs_root(current->fs, &root);
	m = container_of(root.mnt, struct nm_mf_mount, mnt);
	if (nm_mf_mount_ok((unsigned long)m, NULL) &&
	    !get_kernel_nofault(up, &m->mnt_parent) &&
	    !get_kernel_nofault(mp, &m->mnt_mountpoint) && (long)mp < 0) {
		if (up == m)
			ok = mp == root.mnt->mnt_root;
		else
			ok = nm_mf_mount_ok((unsigned long)up, &sb) &&
			     !get_kernel_nofault(dsb, &mp->d_sb) && dsb == sb;
	}
	path_put(&root);
#endif
	return ok;
}

/* Where the statmount arms act, read from the code. Each host kallsyms has is a range
 * for the statfs arm; in a listmount host, the reachability calls after its one
 * security_sb_statfs() call are the loop's. Returns which loop arms have a site. */
static unsigned int nm_mf_find_sites(bool *all_sites, int *statfs_hosts, int *statmount_read,
				     int *statmount_statfs)
{
	static const char * const hosts[] = {
		"__arm64_sys_listmount", "__do_sys_listmount", "do_listmount",
		"__arm64_sys_statmount", "__do_sys_statmount", "do_statmount",
	};
	static const char * const reach[] = { "is_subdir", "is_path_reachable" };
	unsigned int found = 0;
	size_t h, k;

	*all_sites = false;
	*statfs_hosts = *statmount_read = *statmount_statfs = 0;
	for (h = 0; h < ARRAY_SIZE(hosts) && nm_mf_nhost < NM_MF_HOSTS; h++) {
		unsigned long at, size, statfs[2], site[NM_MF_SITES];
		int nf, ns, i;

		if (nm_gp_range(hosts[h], &at, &size))
			continue;
		nm_mf_host[nm_mf_nhost][0] = at;
		nm_mf_host[nm_mf_nhost++][1] = size;
		nf = nm_gp_sites(hosts[h], "security_sb_statfs", statfs, ARRAY_SIZE(statfs));
		*statfs_hosts += nf != 0;
		if (h >= 3) {
			*statmount_read += 1;
			*statmount_statfs += nf != 0;
			continue;
		}
		for (k = 0; k < ARRAY_SIZE(reach); k++) {
			ns = nm_gp_sites(hosts[h], reach[k], site, ARRAY_SIZE(site));
			for (i = 0; i < ns; i++) {
				if (nf == 1 && site[i] < statfs[0])
					continue;
				if (nf != 1)
					*all_sites = true;
				if (nm_mf_nloop == NM_MF_SITES)
					break;
				nm_mf_loop[nm_mf_nloop++] = site[i] + 4;
				found |= 1U << k;
			}
		}
	}
	return found;
}

int nm_mount_filter_init(void)
{
	bool want[ARRAY_SIZE(nm_mf_kp)] = { true, true, true };
	size_t i;
	int armed = 0, nwant = 0;

	/* A LINUX_VERSION_CODE test would miss a backport into an older GKI. */
	if (nm_oot_lookup_opt("__arm64_sys_statmount")) {
		bool all_sites;
		int statfs_hosts, sm_read, sm_statfs;
		unsigned int loop = nm_mf_find_sites(&all_sites, &statfs_hosts, &sm_read, &sm_statfs);

		/* The probe acts on calls from these hosts only, so it needs one that makes them. */
		want[NM_MF_STATFS] = statfs_hosts > 0;
		if (sm_read && !sm_statfs)
			pr_warn("nomount: mount filter: security_sb_statfs is inlined into statmount(2) "
				"on this kernel: %s.\n", nm_mf_surface[NM_MF_STATFS]);
		if (loop && !nm_mf_layout_ok()) {
			pr_warn("nomount: mount filter: struct mount is not laid out as expected, "
				"listmount(2) loop staying visible.\n");
			loop = 0;
		}
		want[NM_MF_SUBDIR] = loop & 1;
		want[NM_MF_REACH] = loop & 2;
		if (!loop)
			pr_warn("nomount: mount filter: no reachability call found in listmount(2), "
				"module-rooted binds staying visible to it.\n");
		else if (all_sites)
			pr_warn("nomount: mount filter: listmount(2) call order unread, a hidden "
				"parent id answers EPERM, not ENOENT.\n");
	}

	for (i = 0; i < ARRAY_SIZE(nm_mf_kp); i++) {
		int rc;

		nm_mf_armed[i] = false;
		if (!want[i])
			continue;
		nwant++;
		rc = register_kprobe(&nm_mf_kp[i]);
		if (rc) {
			pr_warn("nomount: mount filter: cannot probe %s (%d). %s.\n",
				nm_mf_kp[i].symbol_name, rc, nm_mf_surface[i]);
			continue;
		}
		nm_mf_armed[i] = true;
		armed++;
	}

	if (!armed) {
		pr_warn("nomount: mount filter off: a module-rooted bind stays "
			"visible in every mount table.\n");
		return -ENOENT;
	}

	nm_say("nomount: mount filter active (%d/%d surfaces)\n", armed, nwant);
	return 0;
}

void nm_mount_filter_exit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nm_mf_kp); i++) {
		if (!nm_mf_armed[i])
			continue;
		nm_mf_armed[i] = false;
		unregister_kprobe(&nm_mf_kp[i]);
	}
}
