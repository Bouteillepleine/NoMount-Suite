/* The two ADB oracles _ghost closes in-tree, reproduced out-of-tree.
 *
 * In-tree these are early returns inside vfs_statx() and unix_stream_connect().
 * A module cannot edit either, so each becomes a kretprobe that rewrites the
 * return value. Both ghost predicates already gate themselves on an empty rule
 * table and on the calling uid, so there is nothing to test before calling them.
 *
 * The stat guard probes BOTH vfs_getattr() and vfs_getattr_nosec(), because
 * which of them the stat path actually reaches depends on what the compiler
 * inlined. Measured on 6.12.69 with a kretprobe on each: vfs_getattr() took 0
 * hits from a stat while vfs_getattr_nosec() took 473, every one of them
 * reported as "vfs_fstatat+0xac <- vfs_getattr_nosec" - vfs_getattr() had been
 * inlined into vfs_fstatat(), leaving the out-of-line copy that kallsyms still
 * exports with no caller on that path. Probing only the exported name looked
 * correct, registered without error and never fired once. Both are probed
 * because the inlining decision differs across the kernels this module is
 * built for, and both take the same struct path in the first argument. The
 * cost is that these are hot: every stat on the system carries a kretprobe.
 *
 * security_inode_getattr() is probed for the same reason one step earlier.
 * vfs_getattr() runs it before vfs_getattr_nosec() and returns immediately if
 * it refuses, so a caller SELinux already denies never reaches the other two
 * guards and keeps getting EACCES where it should get ENOENT. Measured on the
 * device: a shell uid that SELinux permits was answered "does not exist" by
 * the nosec guard, while the detector, which SELinux denies, still read
 * "Permission denied" for the same path - and EACCES on a path the caller is
 * told does not exist elsewhere is itself the contradiction being closed.
 *
 * unix_find_other() rather than unix_stream_connect(): a kretprobe runs after
 * the body, and rewriting unix_stream_connect()'s return would leave a
 * connection established and the peer notified while telling the caller it was
 * refused. Failing the lookup instead unwinds down the kernel's own error path,
 * and covers unix_dgram_connect() and unix_dgram_sendmsg() as well, which the
 * in-tree patch does not. unix_find_other() hands back a held reference, so the
 * guard drops it before replacing the result.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/thread_info.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/path.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/socket.h>
#include <linux/net.h>
#include <linux/un.h>
#include <net/sock.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/kallsyms.h>
#include <linux/sizes.h>
#include <linux/string.h>
#include <linux/namei.h>
#include <linux/compat.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include <linux/random.h>
#include <linux/seq_file.h>
#include <linux/ptrace.h>
#include <linux/ctype.h>
#include <linux/ioprio.h>
#include <linux/magic.h>
#include <linux/proc_fs.h>
#include <linux/pid_namespace.h>
#include <asm/unistd.h>

#include "ghost.h"
#include "nm_engine.h"
#include "nm_defer.h"
#include "nm_hide.h"
#include "nm_ghost_probes.h"
#include "nm_oot.h"
#include "nm_redirect.h"

/* nomount.c tests these as pointers (`if (!ghost_ctl)`) because in-tree they
 * are weak symbols. Handing it the function directly would make that test a
 * constant and trip -Waddress under CONFIG_WERROR, so the engine is given a
 * pointer to a forwarder and the engine source stays untouched. */
int nm_ghost_ctl_fwd(const char *buf, size_t count)
{
	return ghost_ctl(buf, count);
}

int nm_ghost_get_rule_fwd(int idx, char *out, size_t outsz)
{
	return ghost_get_rule(idx, out, outsz);
}


/* Hide by OWNER, not by name.
 *
 * A path rule cannot close this one. The detector finds a concealed app's
 * /sdcard/Android/data/<pkg> by appending zero-width or ignorable code points
 * to the package name: the name still resolves, but it is no longer the string
 * any rule was written against, and ghost matches the rendered path exactly or
 * by prefix. Every variant is a fresh miss and there are unboundedly many.
 *
 * The inode does not vary. Concealing every inode a concealed uid owns closes
 * the whole family at once, and the table it needs is already live - userspace
 * programs ghost_cuids for the getpriority guard, and nothing else reads it.
 *
 * The caller is never hidden from itself: a uid that appears on both lists has
 * to keep reaching its own files.
 */
static bool nm_gp_owner_uid_concealed(kuid_t kowner)
{
	u32 owner = from_kuid(&init_user_ns, kowner);

	return owner != from_kuid(&init_user_ns, current_uid()) && ghost_uid_concealed(owner);
}

#ifdef get_kernel_nofault
#define NM_GP_PEEK(dst, ptr) get_kernel_nofault(dst, ptr)
#else
#define NM_GP_PEEK(dst, ptr) ({ (dst) = *(ptr); 0; })
#endif

/* A /proc mounted hidepid=2, as Android's is, answers for every other app's pid as if it were
 * absent, or as a bare directory to the calls that skip that check. A different answer for the
 * pids of a concealed uid would single them out, so the owner rule stays off there. */
static bool nm_gp_proc_hides(struct super_block *sb)
{
	unsigned long magic;
	void *info;
	int hide, i;
	kgid_t gid;
	const struct group_info *gi;

	if (NM_GP_PEEK(magic, &sb->s_magic) || magic != PROC_SUPER_MAGIC ||
	    NM_GP_PEEK(info, &sb->s_fs_info) || !info)
		return false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
	if (NM_GP_PEEK(hide, (int *)&((struct proc_fs_info *)info)->hide_pid) ||
	    NM_GP_PEEK(gid, &((struct proc_fs_info *)info)->pid_gid))
		return false;
#else
	if (NM_GP_PEEK(hide, (int *)&((struct pid_namespace *)info)->hide_pid) ||
	    NM_GP_PEEK(gid, &((struct pid_namespace *)info)->pid_gid))
		return false;
#endif
	if (hide < 2)
		return false;
	/* hidepid does not apply to its gid= group. */
	if (gid_eq(current_fsgid(), gid))
		return false;
	gi = current_cred()->group_info;
	for (i = 0; i < gi->ngroups; i++)
		if (gid_eq(gi->gid[i], gid))
			return false;
	return true;
}

static bool nm_gp_owner_concealed(const struct path *path)
{
	struct inode *inode;

	if (!path || !path->dentry)
		return false;
	if (!nm_uid_blocked(from_kuid(&init_user_ns, current_uid())))
		return false;

	inode = d_backing_inode(path->dentry);
	return inode && nm_gp_owner_uid_concealed(inode->i_uid) && !nm_gp_proc_hides(inode->i_sb);
}

struct nm_gp_ctx {
	bool hide;
};

/* The open guard's own: it also needs the open flags and whether the caller is hidden. */
struct nm_gp_open_ctx {
	bool blocked;
	bool hide;
	int oflags;
	unsigned int lookup;	/* path_openat's attempt: LOOKUP_RCU, LOOKUP_REVAL */
	const void *nd;		/* path_openat's nameidata */
	const char *name;
};

/* The security_file_open guard is armed, so do_filp_open can leave plain opens to it. */
static bool nm_gp_fopen_live;

/* The socket probe needs one more field than the others and is a COLD probe, so it gets
 * its own context: nm_gp_ctx is shared by the hot probes at maxactive 512, where every
 * extra byte is multiplied by that. */
struct nm_gp_sock_ctx {
	bool hide;
	int *perr;
};

/* Is this pointer inside the current task's kernel stack?
 *
 * The same bounds object_is_on_stack() checks, open-coded because that helper moved: it
 * lives in <linux/sched.h> up to 4.10 and in <linux/sched/task_stack.h> from 4.11, and
 * including the latter is a fatal error on the 4.9 KMI -- which the LKM matrix caught.
 * `current->stack` and THREAD_SIZE are spelled the same way on every version this module
 * builds for, VMAP_STACK included, so the test needs no version gate of its own.
 */
static bool nm_gp_on_task_stack(const void *p)
{
	unsigned long base = (unsigned long)current->stack;
	unsigned long addr = (unsigned long)p;

	return base && addr >= base && addr < base + THREAD_SIZE;
}

struct nm_gp_upa_ctx {
	struct path *out;
};

/* A lookup by name passes a struct path from the stack and is answered here. A path
 * anywhere else is a struct file's f_path: fstat or statx(AT_EMPTY_PATH) through a
 * handle the caller already holds, which stock answers for any live file. The in-tree
 * cloak gates the lookup in vfs_statx() and leaves those alone too. Where vfs_statx() looks
 * an empty path up like any other (5.10 to 6.1), AT_EMPTY_PATH is answered here as well. */
static bool nm_gp_stat_hide(const struct path *path)
{
	return nm_gp_on_task_stack(path) &&
	       (ghost_hidden_path(path) || nm_gp_owner_concealed(path));
}

static int nm_gp_stat_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_ctx *ctx = (struct nm_gp_ctx *)ri->data;

	ctx->hide = nm_gp_stat_hide((const struct path *)regs->regs[0]);
	return ctx->hide ? 0 : 1;
}

static int nm_gp_stat_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_ctx *ctx = (struct nm_gp_ctx *)ri->data;

	if (ctx->hide)
		regs->regs[0] = (unsigned long)(long)-ENOENT;
	return 0;
}

/* unix_find_other(struct net *, struct sockaddr_un *, int addr_len, int type):
 * the address is in x1 and its length in x2. The name of an abstract socket
 * starts one byte past sun_path, and its length is what is left of addr_len
 * after the header and that leading NUL - the same arithmetic the in-tree
 * patch does at the unix_stream_connect() call site. */
/* unix_find_other() reports failure two different ways, and writing the wrong one is an
 * oops rather than a missed cloak.
 *
 * Read from the kernel sources, per release tag:
 *
 *   <= 5.16  static struct sock *unix_find_other(struct net *, struct sockaddr_un *sunname,
 *                                                int len, int type, unsigned int hash,
 *                                                int *error)
 *            fails with `*error = err; return NULL;` and every caller tests `if (!other)`.
 *   >= 5.17  static struct sock *unix_find_other(struct net *, struct sockaddr_un *sunaddr,
 *                                                int addr_len, int type)
 *            fails with ERR_PTR() and every caller tests `if (IS_ERR(other))`.
 *
 * So an ERR_PTR written into x0 on a 5.10 or 5.15 GKI passes `!other`, and the caller
 * dereferences 0xfffffffffffffff3. A NULL written on 5.17+ passes `IS_ERR()` and the caller
 * dereferences NULL. One handler cannot serve both.
 *
 * On the old convention `int *error` is the SIXTH argument, so x5 under AAPCS64, captured at
 * entry because the return handler sees a different register state.
 *
 * The on-task-stack test is not paranoia about the source: it covers a vendor who
 * backported the refactor into a kernel still calling itself 5.15, where x5 would hold an
 * unrelated leftover value. A caller's `&err` is a local, so it is always on the current
 * task's stack; anything else means we do not understand this kernel, and then we leave the
 * return alone. Failing open on one socket lookup is a cost; crashing is not.
 */
static bool nm_gp_sock_hidden(const struct sockaddr_un *sunaddr, int addr_len)
{
	int namelen = addr_len - (int)offsetof(struct sockaddr_un, sun_path) - 1;

	return sunaddr && namelen > 0 && !sunaddr->sun_path[0] &&
	       ghost_abstract_hidden(sunaddr->sun_path + 1, namelen);
}

/* What a refused lookup returns in place of ret, in this kernel's convention. */
static unsigned long nm_gp_sock_refuse(unsigned long ret, int *perr)
{
	struct sock *sk = (struct sock *)ret;

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
	if (!perr || !nm_gp_on_task_stack(perr))
		return ret;
#endif
	if (!IS_ERR_OR_NULL(sk))
		sock_put(sk);
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
	*perr = -ECONNREFUSED;
	return 0;
#else
	return (unsigned long)ERR_PTR(-ECONNREFUSED);
#endif
}

static int nm_gp_sock_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_sock_ctx *ctx = (struct nm_gp_sock_ctx *)ri->data;

	ctx->hide = nm_gp_sock_hidden((const struct sockaddr_un *)regs->regs[1],
				      (int)regs->regs[2]);
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
	ctx->perr = (int *)regs->regs[5];
#else
	ctx->perr = NULL;
#endif
	return ctx->hide ? 0 : 1;
}

static int nm_gp_sock_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_sock_ctx *ctx = (struct nm_gp_sock_ctx *)ri->data;

	if (ctx->hide)
		regs->regs[0] = nm_gp_sock_refuse(regs->regs[0], ctx->perr);
	return 0;
}

/* One probe for every path-based syscall.
 *
 * In tree, _ghost needs a separate patch per syscall - access, open, readlink,
 * chmod, chown, rename, link, truncate, utimes and the four xattr entry points
 * - because each tests a struct path that lives on its own stack. A kretprobe
 * cannot reach a local, so none of those sites is reachable from a module.
 *
 * They all reach their path the same way: user_path_at() fills the caller's
 * struct path, whose address is the fourth argument. Probing that one function
 * covers the whole family at once, and covers the paths the stat guards cannot
 * see - a stat guard never runs for access(), and that is what still finds a
 * concealed app's storage directory after the name-variant trick.
 *
 * Only a successful resolution is rewritten; a failed lookup returns non-zero and
 * is left alone, which is where the negative dentries would be.
 *
 * The reference user_path_at() took cannot be dropped from a kretprobe handler -
 * nm_defer.c sets out why, and the dentries this fires for are exactly the ones
 * dput() kills rather than retains - so it is handed to nm_path_put_deferred()
 * and released in process context. Leaking it instead is not an option: it pins
 * the mount forever.
 */
static int nm_gp_upa_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_upa_ctx *ctx = (struct nm_gp_upa_ctx *)ri->data;

	ctx->out = (struct path *)regs->regs[3];
	/* Both predicates below answer false for a caller that is not hidden. */
	return nm_uid_blocked(from_kuid(&init_user_ns, current_uid())) ? 0 : 1;
}

static int nm_gp_upa_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_upa_ctx *ctx = (struct nm_gp_upa_ctx *)ri->data;
	struct path *path = ctx->out;

	if ((long)regs->regs[0] != 0 || !path)
		return 0;

	if (ghost_hidden_path(path) || nm_gp_owner_concealed(path)) {
		/* A full pool means the path stays the caller's: answer the lookup
		 * normally rather than put a reference from here. */
		if (!nm_path_put_deferred(path))
			return 0;
		regs->regs[0] = (unsigned long)(long)-ENOENT;
	}
	return 0;
}

/* The uid sweep.
 *
 * The detector calls getpriority(PRIO_USER, uid) across all 10000 app uids and
 * looks for one that owns running tasks while PackageManager shows no package
 * for it. setpriority, ioprio_get and ioprio_set answer the same question.
 *
 * In tree the syscalls skip the task walk for a concealed uid and keep the -ESRCH
 * they start with. Here every per-user call from a hidden app is redirected to a
 * wrapper that runs the syscall on a copy of its arguments, with a concealed uid
 * swapped for an absent one in its own uidhash bucket. A concealed uid and an
 * idle one then take the same path to the kernel's own "no such user" answer, at
 * the same cost; an early return here was a tick faster than that. PRIO_USER is
 * 2, IOPRIO_WHO_USER 3.
 */
#define NM_GP_PRIO_USER 2
#define NM_GP_IOPRIO_WHO_USER 3
#define NM_GP_ABSENT_BITS 0x7f000000	/* above any Android uid, clear of the bits uidhash reads */

static bool nm_gp_prio_gate_for(struct pt_regs *regs, int user)
{
	const struct pt_regs *args = (const struct pt_regs *)regs->regs[0];

	return args && (int)args->regs[0] == user && (int)args->regs[1] &&
	       nm_uid_blocked(from_kuid(&init_user_ns, current_uid()));
}

static bool nm_gp_prio_gate(struct pt_regs *regs)
{
	return nm_gp_prio_gate_for(regs, NM_GP_PRIO_USER);
}

static bool nm_gp_io_gate(struct pt_regs *regs)
{
	return nm_gp_prio_gate_for(regs, NM_GP_IOPRIO_WHO_USER);
}

/* The gate already found the caller hidden. Asking again on a match only costs a tick
 * a miss does not pay. ioprio_set's RT class runs on the real uid. */
static long nm_gp_prio_through(struct nm_rd *rd, const struct pt_regs *uregs, bool keep)
{
	struct pt_regs args = *uregs;
	u32 caller = from_kuid(&init_user_ns, current_uid());
	long ret;

	if (!keep) {
		u32 hide = ghost_uid_concealed_from((u32)(int)args.regs[1], caller);

		args.regs[1] |= -hide & NM_GP_ABSENT_BITS;	/* no branch on the answer */
	}
	ret = (long)nm_rd_call(rd->orig, (unsigned long)&args, 0, 0, 0, 0);
	nm_rd_leave();
	return ret;
}

static struct nm_rd nm_gp_prio_rd[4];

static long nm_gp_getprio_rd(const struct pt_regs *uregs)
{
	return nm_gp_prio_through(&nm_gp_prio_rd[0], uregs, false);
}

static long nm_gp_setprio_rd(const struct pt_regs *uregs)
{
	return nm_gp_prio_through(&nm_gp_prio_rd[1], uregs, false);
}

static long nm_gp_ioget_rd(const struct pt_regs *uregs)
{
	return nm_gp_prio_through(&nm_gp_prio_rd[2], uregs, false);
}

static long nm_gp_ioset_rd(const struct pt_regs *uregs)
{
	return nm_gp_prio_through(&nm_gp_prio_rd[3], uregs,
				  IOPRIO_PRIO_CLASS((int)uregs->regs[2]) == IOPRIO_CLASS_RT);
}

static struct nm_rd nm_gp_prio_rd[4] = {
	{ .sym = "__arm64_sys_getpriority", .wrapper = nm_gp_getprio_rd, .gate = nm_gp_prio_gate,
	  .entry = true },
	{ .sym = "__arm64_sys_setpriority", .wrapper = nm_gp_setprio_rd, .gate = nm_gp_prio_gate,
	  .entry = true },
	{ .sym = "__arm64_sys_ioprio_get", .wrapper = nm_gp_ioget_rd, .gate = nm_gp_io_gate,
	  .entry = true },
	{ .sym = "__arm64_sys_ioprio_set", .wrapper = nm_gp_ioset_rd, .gate = nm_gp_io_gate,
	  .entry = true },
};

static const char * const nm_gp_prio_surface[] = {
	"a concealed uid still reports running tasks to getpriority()",
	"a concealed uid still reports running tasks to setpriority()",
	"a concealed uid still reports running tasks to ioprio_get()",
	"a concealed uid still reports running tasks to ioprio_set()",
};

static int nm_gp_prio_init(void)
{
	size_t i;
	int armed = 0, init = nm_rd_init();

	for (i = 0; i < ARRAY_SIZE(nm_gp_prio_rd); i++) {
		int rc = init ? init : nm_rd_arm(&nm_gp_prio_rd[i]);

		if (rc) {
			pr_warn("nomount: ghost guard: cannot probe %s (%d). %s.\n",
				nm_gp_prio_rd[i].sym, rc, nm_gp_prio_surface[i]);
			continue;
		}
		armed++;
	}
	return armed;
}

static void nm_gp_prio_exit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nm_gp_prio_rd); i++)
		nm_rd_disarm(&nm_gp_prio_rd[i]);
}

/* Invisible-character paths.
 *
 * Measured on this device: a blocked app is refused /sdcard/Android/data with
 * EACCES, then retries the same directory with one Unicode default-ignorable
 * code point appended to the component - and THAT open succeeds. It then lists
 * a directory Android meant to deny it. Captured spellings, all of which opened
 * where the plain name did not:
 *
 *   data+U+00AD  data+U+034F  data+U+180E  data+U+200B
 *   data+U+200C  data+U+200D  data+U+2060  data+U+FEFF
 *
 * Matching rule text cannot close this: the character sits at the component
 * boundary, so every spelling is a new string and there are many. Refusing the
 * CLASS is what closes it. Nothing on a real device needs a zero-width joiner
 * in a path, so for a caller we already hide from, any path carrying one is
 * answered the way a missing path is answered.
 *
 * openat() resolves through do_filp_open(), not user_path_at(), so the guard
 * above never saw these at all. struct filename keeps the resolved name in its
 * first member, which is where the entry handler reads it.
 *
 * name is NULL where it is not known (path_openat before its offset is learned): the
 * return handler then asks only about the file that opened.
 */
static int nm_gp_open_decide(struct nm_gp_open_ctx *ctx, const char *name, const int *op,
			      const void *nd)
{
	ctx->blocked = false;
	ctx->hide = false;
	ctx->name = name;
	ctx->nd = nd;
	/* struct open_flags starts with int open_flag on every kernel this builds for. */
	ctx->oflags = op ? *op : 0;
	if (!nm_uid_blocked(from_kuid(&init_user_ns, current_uid())))
		return 1;
	ctx->blocked = true;

	/* ghost_hidden_name(), not ghost_name_ignorable(). The bare class check made
	 * every path carrying an ignorable code point read as -ENOENT for a hide-listed
	 * uid with no rule naming it -- including the caller's own sandbox, where
	 * open(O_CREAT) answering ENOENT in a directory it had just written to is
	 * impossible on a stock kernel and so proved an interposer in two syscalls. The
	 * replacement asks the rule table about the name and about its stripped form, so
	 * the folded-spelling bypass stays closed and unrelated paths are left alone. See
	 * the note on ghost_hidden_name() for what it does NOT cover (relative names).
	 */
	ctx->hide = name && ghost_hidden_name(name);
	/* Any other open is asked about at security_file_open (or do_dentry_open's entry where
	 * that is inlined), before ->open can sleep (a FIFO with no writer) and pin an instance
	 * here. O_PATH never gets that far. */
	if (!ctx->hide && !(ctx->oflags & O_PATH) && READ_ONCE(nm_gp_fopen_live))
		return 1;
	return 0;
}

static int nm_gp_open_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	const char * const *fname = (const char * const *)regs->regs[1];

	if (!fname)
		return 1;
	return nm_gp_open_decide((struct nm_gp_open_ctx *)ri->data, *fname,
				 (const int *)regs->regs[2], NULL);
}

/* A failure an absent name gets too, so passing it through tells nothing.
 *
 * Rewriting these to -ENOENT is itself the tell: an over-long name or an exhausted fd
 * table answers the same whatever path it named. ELOOP, EINVAL, EOPNOTSUPP, EOVERFLOW and
 * the signal returns come from the object found (a hidden symlink under O_NOFOLLOW, a file
 * without DIO), so they are rewritten. EACCES and EROFS arise for an ABSENT name with
 * O_CREAT too (a read-only mount, an unwritable parent), so nm_gp_open_ret passes them
 * through there and rewrites them otherwise.
 */
static bool nm_gp_errno_is_about_the_call(long err)
{
	switch (err) {
	case -ENAMETOOLONG:
	case -EFAULT:
	case -EMFILE:
	case -ENFILE:
	case -ENOMEM:
		return true;
	default:
		return false;
	}
}

static bool nm_gp_path_ro(const struct path *p)
{
	const struct super_block *sb = p->dentry->d_sb;

#ifdef SB_RDONLY
	if (sb->s_flags & SB_RDONLY)
		return true;
#else
	if (sb->s_flags & MS_RDONLY)
		return true;
#endif
	return p->mnt->mnt_flags & MNT_READONLY;
}

static bool nm_gp_path_hidden(const struct path *p)
{
	return ghost_hidden_path(p) || nm_gp_owner_concealed(p);
}

static bool nm_gp_parent_hidden(const struct path *p)
{
	struct path parent = { .mnt = p->mnt };
	bool hidden;

	rcu_read_lock();
	parent.dentry = READ_ONCE(p->dentry->d_parent);
	hidden = parent.dentry != p->dentry && nm_gp_path_hidden(&parent);
	rcu_read_unlock();
	return hidden;
}

/* What creating an absent name answers, for a hidden one that exists: ENOENT where its
 * directory is hidden too, EROFS on a read-only mount, else EACCES. Where the caller could
 * write that directory stock would create it, and no refusal matches that; EACCES is what
 * an unwritable one answers. */
static int nm_gp_creat_err_path(const struct path *p)
{
	if (nm_gp_parent_hidden(p))
		return -ENOENT;
	return nm_gp_path_ro(p) ? -EROFS : -EACCES;
}

static int nm_gp_creat_err(const struct file *f)
{
	return nm_gp_creat_err_path(&f->f_path);
}

/* struct nameidata starts with path, last and root, then the inode the walk stands on, on
 * every kernel from 5.10 to 6.18, and terminate_walk() clears nd->path but not that. So
 * when path_openat returns, nd->inode is the deepest inode the walk reached: the object
 * that refused the open, or the directory it stopped in. Nothing holds a reference to it
 * by then, so it is read with faults off, and only once live opens have confirmed the
 * offset (a RANDSTRUCT or vendor layout refutes it instead). */
#define NM_GP_ND_INODE	48
#define NM_GP_NDI_VOTES	4
static int nm_gp_ndi_state;	/* 0 unchecked, 1 confirmed, -1 refuted */
static atomic_t nm_gp_ndi_hits = ATOMIC_INIT(0);
static atomic_t nm_gp_ndi_miss = ATOMIC_INIT(0);

static const struct inode *nm_gp_nd_inode(const struct nm_gp_open_ctx *ctx)
{
	if (!ctx->nd || READ_ONCE(nm_gp_ndi_state) <= 0)
		return NULL;
	return *(const struct inode * const *)((const char *)ctx->nd + NM_GP_ND_INODE);
}

/* A plain open that succeeded stands on the inode it opened. */
static void nm_gp_ndi_vote(const struct nm_gp_open_ctx *ctx, const struct file *file)
{
	const struct inode *seen;
	bool hit;

	if (!ctx->nd || READ_ONCE(nm_gp_ndi_state) ||
	    (ctx->oflags & (O_CREAT | O_PATH | __O_TMPFILE)))
		return;
	seen = *(const struct inode * const *)((const char *)ctx->nd + NM_GP_ND_INODE);
	hit = seen == d_inode(file->f_path.dentry);
	if (atomic_inc_return(hit ? &nm_gp_ndi_hits : &nm_gp_ndi_miss) != NM_GP_NDI_VOTES ||
	    cmpxchg(&nm_gp_ndi_state, 0, hit ? 1 : -1))
		return;
	if (hit)
		nm_say("nomount: ghost guard: path_openat's nameidata holds the inode at +%d\n",
		       NM_GP_ND_INODE);
	else
		pr_warn("nomount: ghost guard: path_openat's nameidata has no inode at +%d; a failed open of a concealed owner's file keeps its errno.\n",
			NM_GP_ND_INODE);
}

static bool nm_gp_inode_concealed(const struct inode *inode)
{
#ifdef get_kernel_nofault
	struct super_block *sb;
	kuid_t owner;

	if (!inode || get_kernel_nofault(owner, &inode->i_uid) ||
	    get_kernel_nofault(sb, &inode->i_sb))
		return false;
	return nm_gp_owner_uid_concealed(owner) && !nm_gp_proc_hides(sb);
#else
	return false;
#endif
}

static bool nm_gp_inode_ro(const struct inode *inode)
{
#ifdef get_kernel_nofault
	struct super_block *sb;
	unsigned long flags;

	if (!inode || get_kernel_nofault(sb, &inode->i_sb) ||
	    get_kernel_nofault(flags, &sb->s_flags))
		return false;
#ifdef SB_RDONLY
	return flags & SB_RDONLY;
#else
	return flags & MS_RDONLY;
#endif
#else
	return false;
#endif
}

/* Did the walk stop before the hidden object? nd->last is the component it was on (it
 * follows nd->path), and where that lies inside the name, the name up to it is what was
 * reached. A rule for /data/local/tmp/q/y says nothing about the EACCES that searching a
 * root-only /data/local/tmp/q gives every name under it, so that one passes through. */
#define NM_GP_ND_LAST	16
static bool nm_gp_walk_stopped_short(const struct nm_gp_open_ctx *ctx)
{
	const struct qstr *last;
	const char *name = ctx->name, *at;
	size_t nlen, end;

	if (!name || !ctx->nd || READ_ONCE(nm_gp_ndi_state) <= 0)
		return false;
	last = (const struct qstr *)((const char *)ctx->nd + NM_GP_ND_LAST);
	at = (const char *)last->name;
	nlen = strnlen(name, PATH_MAX);
	if (at <= name || at > name + nlen || last->len > nlen - (size_t)(at - name))
		return false;
	end = at - name + last->len;
	while (end < nlen && name[end] == '/')
		end++;
	return end < nlen && !ghost_hidden_prefix(name, at - name + last->len);
}

static bool nm_gp_ends_slash(const char *name)
{
	size_t n = name ? strnlen(name, PATH_MAX) : 0;

	return n && name[n - 1] == '/';
}

/* What a failed open of a hidden object answers: what the same call gets with the object
 * absent. That is ENOENT, except under O_CREAT, where an absent name is made or refused by
 * its directory: EACCES and EROFS pass, and a failure that found the object (O_EXCL, a
 * directory, a symlink under O_NOFOLLOW) gets what that directory would answer. */
static long nm_gp_fail_answer(const struct nm_gp_open_ctx *ctx, long err,
			      const struct inode *inode)
{
	if (err == -ENOENT || nm_gp_errno_is_about_the_call(err))
		return err;
	if (!(ctx->oflags & O_CREAT))
		return -ENOENT;
	if (err == -EACCES || err == -EROFS)
		return err;
	/* O_CREAT of a name ending in '/' is EISDIR before the name is looked up. */
	if (err == -EISDIR && nm_gp_ends_slash(ctx->name))
		return ghost_hidden_parent(ctx->name) || nm_gp_inode_concealed(inode) ? -ENOENT : err;
	if ((err != -EEXIST && err != -EISDIR && err != -ELOOP) || ghost_hidden_parent(ctx->name))
		return -ENOENT;
	return nm_gp_inode_ro(inode) ? -EROFS : -EACCES;
}

/* What stock answers for an absent name: ENOENT, or EROFS when O_CREAT met a read-only
 * mount. A flat ENOENT for O_CREAT was the tell, since mkdir of the same name and
 * O_CREAT of any sibling answer EROFS there. */
static struct file *nm_gp_open_answer(struct nm_gp_open_ctx *ctx, struct file *file)
{
	long err = -ENOENT;

	if (IS_ERR(file)) {
		const struct inode *inode = nm_gp_nd_inode(ctx);

		if (ctx->hide ? nm_gp_walk_stopped_short(ctx) : !nm_gp_inode_concealed(inode))
			return file;
		return ERR_PTR(nm_gp_fail_answer(ctx, PTR_ERR(file), inode));
	}
	if (!file)
		return file;
	nm_gp_ndi_vote(ctx, file);
	/* The string matched no rule, but a symlinked prefix still names one: ask about the
	 * file that actually opened. */
	if (!ctx->hide && !nm_gp_path_hidden(&file->f_path))
		return file;
#ifdef FMODE_CREATED
	/* The caller made it just now, in a place it could write: not ours to deny. */
	if (file->f_mode & FMODE_CREATED)
		return file;
#endif
	if (ctx->oflags & O_CREAT)
		err = nm_gp_creat_err(file);
	fput(file);
	return ERR_PTR(err);
}

static int nm_gp_open_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_open_ctx *ctx = (struct nm_gp_open_ctx *)ri->data;

	if (ctx->blocked)
		regs->regs[0] = (unsigned long)nm_gp_open_answer(ctx, (struct file *)regs->regs[0]);
	return 0;
}

/* Where LTO folded do_filp_open into the open syscalls they call path_openat themselves,
 * and the out-of-line do_filp_open is left to file_open_name() (measured on the OPlus
 * android13-5.15 kernel: openat, openat2, exec and io_uring). path_openat(nd, op, flags)
 * takes the same open_flags, but the name is in struct nameidata, private to fs/namei.c.
 *
 * Its offset is read off live openat() calls, on the first (RCU) attempt, when nothing but
 * set_nameidata() has written the struct (GKI zero-initialises stack variables). The first
 * word that points at a struct filename whose uptr is the syscall's own path argument and
 * whose name is its own iname is the member; both are read with faults off. Past the end
 * of the struct the caller's frame holds its own copy of the pointer (measured on 6.1:
 * +200 is the member, +296 the caller's), which is why it is the first. Until
 * NM_GP_ND_VOTES calls agree the name is unknown, and the return handler asks only about
 * the file that opened, which still answers O_PATH. */
#define NM_GP_ND_SCAN	384
#define NM_GP_ND_VOTES	4
#define NM_GP_ND_TRIES	4096
#define NM_GP_ND_GAVEUP	(-2)

static int nm_gp_nd_off = -1;
static int nm_gp_nd_cand = -1;
static unsigned int nm_gp_nd_votes;
static atomic_t nm_gp_nd_tries = ATOMIC_INIT(0);
static DEFINE_RAW_SPINLOCK(nm_gp_nd_lock);

static bool nm_gp_on_stack(const void *p, size_t len)
{
	unsigned long base = (unsigned long)current->stack;
	unsigned long addr = (unsigned long)p;

	return base && addr >= base && addr + len <= base + THREAD_SIZE;
}

static void nm_gp_nd_learn(const void *nd, unsigned int lookup)
{
#ifdef get_kernel_nofault
	const struct pt_regs *u = task_pt_regs(current);
	const char __user *arg;
	int off, found = -1, learned = -1;

	if (!(lookup & LOOKUP_RCU) || is_compat_task() || (u->syscallno != __NR_openat
#ifdef __NR_openat2
							   && u->syscallno != __NR_openat2
#endif
							   ))
		return;
	arg = (const char __user *)u->regs[1];
	for (off = 0; off < NM_GP_ND_SCAN; off += sizeof(void *)) {
		const struct filename * const *w =
			(const struct filename * const *)((const char *)nd + off);
		const struct filename *fn;
		const char __user *up;
		const char *name;

		if (!nm_gp_on_stack(w, sizeof(*w)))
			break;
		fn = *w;
		if ((long)fn >= 0 || !IS_ALIGNED((unsigned long)fn, sizeof(void *)))
			continue;
		if (get_kernel_nofault(name, &fn->name) || get_kernel_nofault(up, &fn->uptr) ||
		    name != fn->iname || up != arg)
			continue;
		found = off;
		break;
	}
	if (found < 0) {
		if (atomic_inc_return(&nm_gp_nd_tries) == NM_GP_ND_TRIES) {
			WRITE_ONCE(nm_gp_nd_off, NM_GP_ND_GAVEUP);
			pr_warn("nomount: ghost guard: path_openat's name not found; a failed open of a hidden name keeps its errno.\n");
		}
		return;
	}
	if (!raw_spin_trylock(&nm_gp_nd_lock))
		return;
	if (READ_ONCE(nm_gp_nd_off) == -1) {
		if (found != nm_gp_nd_cand) {
			nm_gp_nd_cand = found;
			nm_gp_nd_votes = 0;
		}
		if (++nm_gp_nd_votes == NM_GP_ND_VOTES) {
			WRITE_ONCE(nm_gp_nd_off, found);
			learned = found;
		}
	}
	raw_spin_unlock(&nm_gp_nd_lock);
	if (learned >= 0)
		nm_say("nomount: ghost guard: path_openat's name is at nameidata+%d\n", learned);
#endif
}

static const char *nm_gp_nd_name(const void *nd)
{
#ifdef get_kernel_nofault
	int off = READ_ONCE(nm_gp_nd_off);
	const struct filename *fn;
	const char *name;

	if (off < 0 ||
	    get_kernel_nofault(fn, (const struct filename * const *)((const char *)nd + off)) ||
	    (long)fn >= 0 || get_kernel_nofault(name, &fn->name))
		return NULL;
	return name;
#else
	return NULL;
#endif
}

/* The struct filename itself, once its offset is learned; live for the whole call. */
static const struct filename *nm_gp_nd_fn(const void *nd)
{
#ifdef get_kernel_nofault
	int off = READ_ONCE(nm_gp_nd_off);
	const struct filename *fn;

	if (off < 0 ||
	    get_kernel_nofault(fn, (const struct filename * const *)((const char *)nd + off)) ||
	    (long)fn >= 0)
		return NULL;
	return fn;
#else
	return NULL;
#endif
}

static int nm_gp_pathat_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_open_ctx *ctx = (struct nm_gp_open_ctx *)ri->data;
	const void *nd = (const void *)regs->regs[0];
	const int *op = (const int *)regs->regs[1];

	if (!nm_gp_on_stack(nd, NM_GP_ND_INODE + sizeof(void *)))
		return 1;
	ctx->lookup = (unsigned int)regs->regs[2];
	if (READ_ONCE(nm_gp_nd_off) == -1)
		nm_gp_nd_learn(nd, ctx->lookup);
	if (!nm_uid_blocked(from_kuid(&init_user_ns, current_uid())))
		return 1;
	/* Every caller passes its own local open_flags: anything else is not this signature. */
	return nm_gp_open_decide(ctx, nm_gp_nd_name(nd),
				 nm_gp_on_stack(op, sizeof(*op)) ? op : NULL, nd);
}

/* do_filp_open retries on these, and the next attempt gets its own verdict. */
static bool nm_gp_pathat_retry(const struct nm_gp_open_ctx *ctx, long r)
{
	return (r == -ECHILD && (ctx->lookup & LOOKUP_RCU)) ||
	       (r == -ESTALE && !(ctx->lookup & LOOKUP_REVAL));
}

static int nm_gp_pathat_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_open_ctx *ctx = (struct nm_gp_open_ctx *)ri->data;

	if (nm_gp_pathat_retry(ctx, (long)regs_return_value(regs)))
		return 0;
	return nm_gp_open_ret(ri, regs);
}

/* The concealed-owner answer for the opens the guard above leaves to the open check.
 *
 * A failed open never reaches that check, so EISDIR, EEXIST or ENOTDIR came back about a
 * directory or file a concealed uid owns, which stat() and access() already call absent.
 * The name says nothing here, only the inode the walk stopped on does, so this has to see
 * every open a hidden caller makes. Such a caller can park those (a FIFO with no writer),
 * which is why this is a second kretprobe with its own pool: draining it costs this answer
 * only, never the guard above.
 */
static int nm_gp_own_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_open_ctx *ctx = (struct nm_gp_open_ctx *)ri->data;
	const void *nd = (const void *)regs->regs[0];
	const int *op = (const int *)regs->regs[1];

	/* O_PATH opens are the guard above's. */
	if (READ_ONCE(nm_gp_ndi_state) < 0 ||
	    !nm_uid_blocked(from_kuid(&init_user_ns, current_uid())) ||
	    !nm_gp_on_stack(nd, NM_GP_ND_INODE + sizeof(void *)) ||
	    !nm_gp_on_stack(op, sizeof(*op)) || (*op & O_PATH))
		return 1;
	ctx->blocked = true;
	ctx->hide = false;
	ctx->oflags = *op;
	ctx->lookup = (unsigned int)regs->regs[2];
	ctx->nd = nd;
	ctx->name = NULL;
	return 0;
}

static struct file *nm_gp_own_answer(struct nm_gp_open_ctx *ctx, struct file *file)
{
	const struct inode *inode;

	if (!IS_ERR(file)) {
		if (file)
			nm_gp_ndi_vote(ctx, file);
		return file;
	}
	inode = nm_gp_nd_inode(ctx);
	if (!nm_gp_inode_concealed(inode))
		return file;
	ctx->name = nm_gp_nd_name(ctx->nd);
	return ERR_PTR(nm_gp_fail_answer(ctx, PTR_ERR(file), inode));
}

static int nm_gp_own_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_gp_open_ctx *ctx = (struct nm_gp_open_ctx *)ri->data;
	struct file *file = (struct file *)regs_return_value(regs);

	if (!nm_gp_pathat_retry(ctx, (long)file))
		regs->regs[0] = (unsigned long)nm_gp_own_answer(ctx, file);
	return 0;
}

/* An open that resolved to a hidden file, refused before it happens.
 *
 * do_filp_open's return handler sees the file after the open: ->open has run, O_TRUNC has
 * truncated, and the fput it ends with sends IN_CLOSE_* naming the entry (IN_OPEN as well
 * on 6.10+). security_file_open runs in do_dentry_open before all of that, and a failure
 * there unwinds a file that was never FMODE_OPENED, so __fput reports nothing. O_PATH
 * returns before it, which is why do_filp_open still answers those.
 *
 * Decided at entry from a kprobe, which holds nothing per call.
 */
static int nm_gp_fopen_verdict(struct file *file)
{
	if (!file || !nm_uid_blocked(from_kuid(&init_user_ns, current_uid())))
		return 0;
	if (!ghost_hidden_path(&file->f_path) && !nm_gp_owner_concealed(&file->f_path))
		return 0;
#ifdef FMODE_CREATED
	if (file->f_mode & FMODE_CREATED)
		return 0;
#endif
	/* f_flags still carries O_CREAT here; do_dentry_open clears it after ->open. */
	return (file->f_flags & O_CREAT) ? nm_gp_creat_err(file) : -ENOENT;
}

/* Where LTO inlined security_file_open (android12/13-5.10, android13/14-5.15 GKI), its
 * out-of-line copy has no caller and a probe on it never fires. Its fsnotify_perm call
 * cannot be probed either: fsnotify_perm also serves every read() and write(), and arm64
 * refuses a probe on the call instruction when a casal sits before it in the function.
 * do_dentry_open is still a real function there and every open runs through it, so the
 * probe goes on its entry. A refusal returns straight to the caller with the errno, before
 * do_dentry_open has taken anything to put back. The same handler serves security_file_open
 * where it is out of line. */
static int nm_gp_dopen_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *file = (struct file *)regs->regs[0];
	int err;

	if (!file || (file->f_flags & O_PATH))
		return 0;
	err = nm_gp_fopen_verdict(file);
	if (!err)
		return 0;
	nm_kp_return(regs, (unsigned long)(long)err);
	return 1;
}

static struct kprobe nm_gp_dopen = { .pre_handler = nm_gp_dopen_pre };
static bool nm_gp_dopen_armed, nm_gp_dopen_kp;

/* The open path's functions, and do_dentry_open last: where its body can end up inlined. */
static const char * const nm_gp_open_hosts[] = { "path_openat", "vfs_open", "finish_open",
						 "do_dentry_open" };
#define NM_GP_HOST_DOPEN (ARRAY_SIZE(nm_gp_open_hosts) - 1)

static char nm_gp_symbuf[KSYM_SYMBOL_LEN];

/* Is addr inside `name` (or an LTO-suffixed copy of it)? Its offset and length come back. */
static bool nm_gp_sym_is(unsigned long addr, const char *name, unsigned long *off,
			 unsigned long *size)
{
	size_t n = strlen(name);
	char *plus, *slash;

	snprintf(nm_gp_symbuf, sizeof(nm_gp_symbuf), "%pS", (void *)addr);
	if (strncmp(nm_gp_symbuf, name, n) || (nm_gp_symbuf[n] != '+' && nm_gp_symbuf[n] != '.'))
		return false;
	plus = strrchr(nm_gp_symbuf, '+');
	slash = strrchr(nm_gp_symbuf, '/');
	if (!plus || !slash || slash < plus)
		return false;
	*slash = 0;
	return !kstrtoul(plus + 1, 16, off) && !kstrtoul(slash + 1, 16, size);
}

static unsigned long nm_gp_sym_addr(const char *name)
{
	struct kprobe kp = { .symbol_name = name, .flags = KPROBE_FLAG_DISABLED };
	unsigned long addr;

	if (register_kprobe(&kp))
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

/* Which of names[] the function `host` calls with a bl: bit i for names[i]. *start gets
 * host's address, or 0 where kallsyms does not have it or it is too large to read. LTO
 * makes syscalls large: OPlus 5.15's __arm64_sys_fcntl is 27 KiB, its path_openat 44. */
static unsigned long nm_gp_scan(const char *host, const char * const *names, size_t n,
				unsigned long *start, bool tail)
{
	unsigned long at = nm_gp_sym_addr(host), off, size, pc, mask = 0;
	size_t i;

	if (start)
		*start = 0;
	if (!at || !nm_gp_sym_is(at, host, &off, &size) || off > at || size > SZ_64K)
		return 0;
	at -= off;
	if (start)
		*start = at;
	for (pc = at; pc + 4 <= at + size; pc += 4) {
		u32 insn = le32_to_cpu(*(const __le32 *)pc);
		unsigned long to;

		if ((insn & 0xfc000000) != 0x94000000 &&
		    (!tail || (insn & 0xfc000000) != 0x14000000))
			continue;
		to = pc + (long)sign_extend32((insn & 0x03ffffff) << 2, 27);
		for (i = 0; i < n; i++)
			if (nm_gp_sym_is(to, names[i], &off, &size) && !off)
				mask |= 1UL << i;
	}
	return mask;
}

unsigned long nm_gp_calls(const char *host, const char * const *names, size_t n,
			  unsigned long *start)
{
	return nm_gp_scan(host, names, n, start, false);
}

unsigned long nm_gp_reaches(const char *host, const char * const *names, size_t n,
			    unsigned long *start)
{
	return nm_gp_scan(host, names, n, start, true);
}

int nm_gp_range(const char *host, unsigned long *start, unsigned long *size)
{
	unsigned long at = nm_gp_sym_addr(host), off;

	if (!at || !nm_gp_sym_is(at, host, &off, size) || off > at || *size > SZ_64K)
		return -ENOENT;
	*start = at - off;
	return 0;
}

int nm_gp_sites(const char *host, const char *callee, unsigned long *sites, int max)
{
	unsigned long at, size, pc, off, sz;
	int n = 0;

	if (nm_gp_range(host, &at, &size))
		return 0;
	for (pc = at; pc + 4 <= at + size; pc += 4) {
		u32 insn = le32_to_cpu(*(const __le32 *)pc);
		unsigned long to;

		if ((insn & 0xfc000000) != 0x94000000)
			continue;
		to = pc + (long)sign_extend32((insn & 0x03ffffff) << 2, 27);
		if (!nm_gp_sym_is(to, callee, &off, &sz) || off)
			continue;
		if (n == max)
			return -E2BIG;
		sites[n++] = pc;
	}
	return n;
}

/* Does any of hosts[] call or tail-call callee's out-of-line copy? */
static bool nm_gp_reached(const char * const *hosts, size_t n, const char *callee)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (nm_gp_scan(hosts[i], &callee, 1, NULL, true) & 1)
			return true;
	return false;
}

enum nm_gp_open_site { NM_GP_SITE_FILP, NM_GP_SITE_PATHAT, NM_GP_SITE_FOLDED };

/* Where the open guard goes. path_openat holds the nameidata the failure answers read, so
 * it is the probe wherever openat() and openat2() reach it through a bl: from do_filp_open
 * (PATHAT, every GKI measured), or from the syscalls themselves where LTO folded
 * do_filp_open into them (FOLDED, OPlus android13-5.15). Each syscall's chain is read from
 * the top, and the first function on it that calls either one says. */
static enum nm_gp_open_site nm_gp_open_site(void)
{
	static const char * const callee[] = { "do_filp_open", "path_openat" };
	static const char * const chain[][3] = {
		{ "__arm64_sys_openat", "do_sys_openat2", "do_sys_open" },
		{ "__arm64_sys_openat2", "do_sys_openat2", NULL },
	};
	bool via_filp = false, folded = false;
	size_t s, i;

	for (s = 0; s < ARRAY_SIZE(chain); s++) {
		for (i = 0; i < ARRAY_SIZE(chain[s]) && chain[s][i]; i++) {
			unsigned long m = nm_gp_calls(chain[s][i], callee, ARRAY_SIZE(callee), NULL);

			if (m & 1) {
				via_filp = true;
				break;
			}
			if (m & 2) {
				folded = true;
				break;
			}
		}
	}
	if (folded)
		return NM_GP_SITE_FOLDED;
	if (via_filp && (nm_gp_calls("do_filp_open", callee + 1, 1, NULL) & 1))
		return NM_GP_SITE_PATHAT;
	return NM_GP_SITE_FILP;
}

enum nm_gp_fopen_mode { NM_GP_FOPEN_NONE, NM_GP_FOPEN_CALLEE, NM_GP_FOPEN_DOPEN };

/* Read the open path's own code for the calls the open check makes. A bl to
 * security_file_open means it is out of line and probing it covers every open, as long
 * as no host also holds an inlined copy, which shows as a direct bl to fsnotify_perm.
 * Where only do_dentry_open holds that, its entry is the one place every open passes. */
static enum nm_gp_fopen_mode nm_gp_fopen_scan(void)
{
	static const char * const callee[] = { "security_file_open", "fsnotify_perm" };
	bool sfo = false, fsn_elsewhere = false, fsn_dopen = false;
	size_t h;

	for (h = 0; h < ARRAY_SIZE(nm_gp_open_hosts); h++) {
		unsigned long at, m = nm_gp_calls(nm_gp_open_hosts[h], callee,
						  ARRAY_SIZE(callee), &at);

		if (h == NM_GP_HOST_DOPEN && at)
			nm_gp_dopen.addr = (kprobe_opcode_t *)at;
		if (m & 1)
			sfo = true;
		if (m & 2)
			*(h == NM_GP_HOST_DOPEN ? &fsn_dopen : &fsn_elsewhere) = true;
	}
	if (sfo && !fsn_dopen && !fsn_elsewhere)
		return NM_GP_FOPEN_CALLEE;
	if (!sfo && fsn_dopen && !fsn_elsewhere && nm_gp_dopen.addr)
		return NM_GP_FOPEN_DOPEN;
	return NM_GP_FOPEN_NONE;
}

static bool nm_gp_gate(struct pt_regs *regs)
{
	return nm_uid_blocked(from_kuid(&init_user_ns, current_uid()));
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
/* filename_lookup and filename_create put the name they are given up to 5.14. */
#define NM_GP_NAME_EATEN (LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0))

static unsigned long nm_gp_lookup_fn, nm_gp_getname_fn, nm_gp_putname_fn;

static struct nm_rd nm_gp_rd_open, nm_gp_rd_create, nm_gp_rd_unlink, nm_gp_rd_rmdir,
	nm_gp_rd_rename;

static struct filename *nm_gp_getname(const char *s)
{
	return (struct filename *)nm_rd_call(nm_gp_getname_fn, (unsigned long)s, 0, 0, 0, 0);
}

static void nm_gp_putname(struct filename *fn)
{
	if (!IS_ERR_OR_NULL(fn))
		nm_rd_call(nm_gp_putname_fn, (unsigned long)fn, 0, 0, 0, 0);
}

static void nm_gp_hold(struct filename *fn)
{
#if NM_GP_NAME_EATEN
	if (!IS_ERR_OR_NULL(fn))
		fn->refcnt++;
#endif
}

static void nm_gp_release(struct filename *fn)
{
#if NM_GP_NAME_EATEN
	nm_gp_putname(fn);
#endif
}

/* filename_lookup() on a copy of s, past the guard. */
static int nm_gp_raw_lookup(int dfd, const char *s, unsigned int flags, struct path *root,
			    struct path *out)
{
	struct filename *fn = nm_gp_getname(s);
	int err;

	if (IS_ERR_OR_NULL(fn))
		return fn ? PTR_ERR(fn) : -ENOMEM;
	err = (int)nm_rd_call(nm_gp_lookup_fn, (unsigned long)(long)dfd, (unsigned long)fn, flags,
			      (unsigned long)out, (unsigned long)root);
#if !NM_GP_NAME_EATEN
	nm_gp_putname(fn);
#endif
	return err;
}

/* Failures that mean the walk reached something: stock answers ENOENT with it absent. */
static bool nm_gp_found_err(long err)
{
	return err == -EACCES || err == -ENOTDIR || err == -ELOOP;
}

static size_t nm_gp_comp_end(const char *name, size_t len, unsigned int k)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (name[i] != '/' && (i + 1 == len || name[i + 1] == '/') && !--k)
			return i + 1;
	return 0;
}

/* Is the deepest prefix of name that resolves hidden? A prefix resolves only if every
 * shorter one does, so it is found by bisection. last is the call's own LOOKUP_FOLLOW for
 * the final component: a symlink there it did not follow is the object it found. */
static bool nm_gp_stop_hidden(int dfd, const char *name, struct path *root, unsigned int last)
{
	size_t len = strnlen(name, PATH_MAX), end, i;
	unsigned int lo = 0, hi = 0, mid, all;
	struct path best = {}, p;
	bool hidden = false;
	char *buf;

	if (!len || len >= PATH_MAX)
		return false;
	for (i = 0; i < len; i++)
		if (name[i] != '/' && (i + 1 == len || name[i + 1] == '/'))
			hi++;
	all = hi;
	if (name[len - 1] == '/')
		last = LOOKUP_FOLLOW;
	buf = kmalloc(len + 1, GFP_KERNEL);
	if (!buf)
		return false;
	while (lo < hi) {
		mid = lo + (hi - lo + 1) / 2;
		end = nm_gp_comp_end(name, len, mid);
		memcpy(buf, name, end);
		buf[end] = '\0';
		if (nm_gp_raw_lookup(dfd, buf, mid == all ? last : LOOKUP_FOLLOW, root, &p)) {
			hi = mid - 1;
			continue;
		}
		if (best.dentry)
			path_put(&best);
		best = p;
		lo = mid;
	}
	kfree(buf);
	if (best.dentry) {
		hidden = nm_gp_path_hidden(&best);
		path_put(&best);
	}
	return hidden;
}

static bool nm_gp_last_dot(const char *name)
{
	size_t n = strnlen(name, PATH_MAX), s;

	while (n && name[n - 1] == '/')
		n--;
	for (s = n; s && name[s - 1] != '/'; s--)
		;
	return (n - s == 1 || n - s == 2) && name[s] == '.' && name[n - 1] == '.';
}

static char *nm_gp_prefix(const char *name, size_t n)
{
	char *buf = kmalloc(n + 1, GFP_KERNEL);

	if (buf) {
		memcpy(buf, name, n);
		buf[n] = '\0';
	}
	return buf;
}

/* Is the directory holding name's last component hidden, or stopped at something that is? */
static bool nm_gp_dir_hidden(int dfd, const char *name)
{
	size_t n = strnlen(name, PATH_MAX);
	bool hidden;
	char *buf;

	while (n && name[n - 1] == '/')
		n--;
	while (n && name[n - 1] != '/')
		n--;
	if (!n)
		return false;
	buf = nm_gp_prefix(name, n);
	if (!buf)
		return false;
	hidden = nm_gp_stop_hidden(dfd, buf, NULL, LOOKUP_FOLLOW);
	kfree(buf);
	return hidden;
}

/* The final component itself, as these calls look it up: "file/" is ENOTDIR to a lookup, and
 * "link/" would follow. */
static int nm_gp_last_lookup(int dfd, const char *name, struct path *p)
{
	size_t n = strnlen(name, PATH_MAX), len = n;
	char *buf;
	int err;

	while (n > 1 && name[n - 1] == '/')
		n--;
	if (n == len)
		return nm_gp_raw_lookup(dfd, name, 0, NULL, p);
	buf = nm_gp_prefix(name, n);
	if (!buf)
		return -ENOMEM;
	err = nm_gp_raw_lookup(dfd, buf, 0, NULL, p);
	kfree(buf);
	return err;
}

/* A name to unlink, rmdir or rename away. 0: nothing on it is hidden. -ENOENT: stock would
 * not reach its directory. 1: the directory is visible; *ro says if it is read-only. */
static int nm_gp_gone(int dfd, const char *name, bool *ro)
{
	struct path p;
	int r = 0, err = nm_gp_last_lookup(dfd, name, &p);

	if (err)
		return nm_gp_found_err(err) && nm_gp_stop_hidden(dfd, name, NULL, 0) ? -ENOENT : 0;
	if (nm_gp_path_hidden(&p)) {
		r = nm_gp_last_dot(name) || nm_gp_parent_hidden(&p) ? -ENOENT : 1;
		*ro = nm_gp_path_ro(&p);
	}
	path_put(&p);
	return r;
}

/* name with its last component swapped for one that does not exist. */
static char *nm_gp_absent_str(const char *name)
{
	size_t len = strnlen(name, PATH_MAX), end = len, start, o;
	u64 r[2];
	char *buf;

	while (end > 1 && name[end - 1] == '/')
		end--;
	for (start = end; start && name[start - 1] != '/'; start--)
		;
	buf = kmalloc(len + 40, GFP_KERNEL);
	if (!buf)
		return NULL;
	get_random_bytes(r, sizeof(r));
	memcpy(buf, name, start);
	o = start + sprintf(buf + start, ".%016llx%016llx", r[0], r[1]);
	memcpy(buf + o, name + end, len - end);
	buf[o + len - end] = '\0';
	return buf;
}

static struct filename *nm_gp_absent_name(const char *name)
{
	char *buf = nm_gp_absent_str(name);
	struct filename *fn;

	if (!buf)
		return NULL;
	fn = nm_gp_getname(buf);
	kfree(buf);
	return fn;
}

/* A kernel copy of a user path, or NULL where getname() would fail. */
static char *nm_gp_ucopy(const char __user *u)
{
	char *buf = kmalloc(PATH_MAX, GFP_KERNEL);
	long n;

	if (!buf)
		return NULL;
	n = strncpy_from_user(buf, u, PATH_MAX);
	if (n > 0 && n < PATH_MAX)
		return buf;
	kfree(buf);
	return NULL;
}

/* do_unlinkat, do_rmdir and do_renameat2 take the user's strings on 5.10 before the io_uring
 * backport (5.10.107) and struct filename after it (5.10.272), so one build meets both. Each
 * says which by calling getname itself or not, read once at arm time: an argument's value
 * cannot say, since a bad user pointer can hold a kernel address. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
static struct nm_rd * const nm_gp_abi_rd[] = { &nm_gp_rd_unlink, &nm_gp_rd_rmdir,
					       &nm_gp_rd_rename };
static bool nm_gp_abi_user[ARRAY_SIZE(nm_gp_abi_rd)];

static bool nm_gp_rd_user(const struct nm_rd *rd)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nm_gp_abi_rd); i++)
		if (rd == nm_gp_abi_rd[i])
			return nm_gp_abi_user[i];
	return false;
}

static bool nm_gp_rd_abi_known(const struct nm_rd *rd)
{
	static const char * const gn[] = { "getname", "getname_flags" };
	unsigned long at, m;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nm_gp_abi_rd); i++)
		if (rd == nm_gp_abi_rd[i])
			break;
	if (i == ARRAY_SIZE(nm_gp_abi_rd))
		return true;
	m = nm_gp_scan(rd->sym, gn, ARRAY_SIZE(gn), &at, true);
	nm_gp_abi_user[i] = m != 0;
	return at != 0;
}

/* A struct filename is kernel memory; anything else passes through untouched. */
#define NM_GP_KNAME(p) ((unsigned long)(p) >= PAGE_OFFSET)
#else
static bool nm_gp_rd_user(const struct nm_rd *rd) { return false; }
static bool nm_gp_rd_abi_known(const struct nm_rd *rd) { return true; }
#define NM_GP_KNAME(p) true
#endif

/* Emptied as well: a 6.18 caller that declared the path __free(path_put) puts it again. */
static void nm_gp_path_drop(struct path *path)
{
	path_put(path);
	path->dentry = NULL;
	path->mnt = NULL;
}

static int nm_gp_lookup_rd(int dfd, struct filename *name, unsigned int flags,
			   struct path *path, struct path *root)
{
	int err;

	nm_gp_hold(name);
	err = (int)nm_rd_call(nm_gp_lookup_fn, (unsigned long)(long)dfd, (unsigned long)name,
			      flags, (unsigned long)path, (unsigned long)root);
	if (!err && nm_gp_path_hidden(path)) {
		nm_gp_path_drop(path);
		err = -ENOENT;
	} else if (nm_gp_found_err(err) && !IS_ERR_OR_NULL(name) &&
		   nm_gp_stop_hidden(dfd, name->name, root, flags & LOOKUP_FOLLOW)) {
		err = -ENOENT;
	}
	nm_gp_release(name);
	nm_rd_leave();
	return err;
}

static struct nm_rd nm_gp_rd_lookup = {
	.sym = "filename_lookup", .wrapper = nm_gp_lookup_rd, .gate = nm_gp_gate,
};

static struct nm_rd nm_gp_rd_upa;

/* user_path_at_empty, or user_path_at from 6.8, where LTO inlined filename_lookup into it. */
static int nm_gp_upa_rd(int dfd, const char __user *uname, unsigned int flags,
			struct path *path, int *empty)
{
	int err;
	char *buf;

	err = (int)nm_rd_call(nm_gp_rd_upa.orig, (unsigned long)(long)dfd, (unsigned long)uname,
			      flags, (unsigned long)path, (unsigned long)empty);
	if (!err && nm_gp_path_hidden(path)) {
		nm_gp_path_drop(path);
		err = -ENOENT;
	} else if (nm_gp_found_err(err) && (buf = nm_gp_ucopy(uname))) {
		if (nm_gp_stop_hidden(dfd, buf, NULL, flags & LOOKUP_FOLLOW))
			err = -ENOENT;
		kfree(buf);
	}
	nm_rd_leave();
	return err;
}

static struct nm_rd nm_gp_rd_upa = {
	.wrapper = nm_gp_upa_rd, .gate = nm_gp_gate,
};

static struct nm_rd nm_gp_rd_kp;

/* kern_path, where LTO inlined filename_lookup into it (OPlus 6.1): unix_find_other's lookup. */
static int nm_gp_kp_rd(const char *name, unsigned int flags, struct path *path)
{
	int err = (int)nm_rd_call(nm_gp_rd_kp.orig, (unsigned long)name, flags,
				  (unsigned long)path, 0, 0);

	if (!err && nm_gp_path_hidden(path)) {
		nm_gp_path_drop(path);
		err = -ENOENT;
	} else if (nm_gp_found_err(err) && name &&
		   nm_gp_stop_hidden(AT_FDCWD, name, NULL, flags & LOOKUP_FOLLOW)) {
		err = -ENOENT;
	}
	nm_rd_leave();
	return err;
}

static struct nm_rd nm_gp_rd_kp = {
	.sym = "kern_path", .wrapper = nm_gp_kp_rd, .gate = nm_gp_gate,
};

/* EEXIST for a hidden name: what creating it answers with it absent. */
static int nm_gp_exists_err(int dfd, const char *name, unsigned int lookup_flags)
{
	size_t len = strnlen(name, PATH_MAX), n = len;
	struct path p;
	char *buf;
	int err = 0;

	while (n > 1 && name[n - 1] == '/')
		n--;
	buf = kmalloc(n + 1, GFP_KERNEL);
	if (!buf)
		return 0;
	memcpy(buf, name, n);
	buf[n] = '\0';
	if (!nm_gp_raw_lookup(dfd, buf, 0, NULL, &p)) {
		if (nm_gp_path_hidden(&p))
			err = n < len && !(lookup_flags & LOOKUP_DIRECTORY) ? -ENOENT :
			      nm_gp_creat_err_path(&p);
		path_put(&p);
	}
	kfree(buf);
	return err;
}

static struct dentry *nm_gp_create_rd(int dfd, struct filename *name, struct path *path,
				      unsigned int lookup_flags)
{
	struct dentry *d;
	int err;

	nm_gp_hold(name);
	d = (struct dentry *)nm_rd_call(nm_gp_rd_create.orig, (unsigned long)(long)dfd,
					(unsigned long)name, (unsigned long)path, lookup_flags, 0);
	if (d == ERR_PTR(-EEXIST) && !IS_ERR_OR_NULL(name)) {
		err = nm_gp_exists_err(dfd, name->name, lookup_flags);
		if (err)
			d = ERR_PTR(err);
	}
	nm_gp_release(name);
	nm_rd_leave();
	return d;
}

static long nm_gp_remove(struct nm_rd *rd, int dfd, struct filename *name)
{
	bool user = nm_gp_rd_user(rd), ro = false;
	char *buf = user ? nm_gp_ucopy((const char __user *)name) : NULL;
	const char *s = user ? buf :
			IS_ERR_OR_NULL(name) || !NM_GP_KNAME(name) ? NULL : name->name;
	int r = s ? nm_gp_gone(dfd, s, &ro) : 0;

	kfree(buf);
	if (!r)
		return (int)nm_rd_call(rd->orig, (unsigned long)(long)dfd, (unsigned long)name, 0, 0, 0);
	if (!user)
		nm_gp_putname(name);
	return r < 0 ? r : ro ? -EROFS : -ENOENT;
}

static long nm_gp_unlink_rd(int dfd, struct filename *name)
{
	long r = nm_gp_remove(&nm_gp_rd_unlink, dfd, name);

	nm_rd_leave();
	return r;
}

static long nm_gp_rmdir_rd(int dfd, struct filename *name)
{
	long r = nm_gp_remove(&nm_gp_rd_rmdir, dfd, name);

	nm_rd_leave();
	return r;
}

static bool nm_gp_rename_flags_ok(unsigned int flags)
{
	return !(flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) &&
	       !((flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) && (flags & RENAME_EXCHANGE));
}

/* renameat2() tells whether the new name exists before it checks any permission. EXCHANGE
 * onto a hidden one sets *r to 2: an absent name takes its place and can only fail. For
 * NOREPLACE that could make a stray file, so what EEXIST becomes is returned instead. */
static int nm_gp_rename_onto(int olddfd, const char *old, int newdfd, const char *new,
			     unsigned int flags, int *r)
{
	bool ro = false, dir;
	struct path p;
	int g;

	if (!(flags & (RENAME_NOREPLACE | RENAME_EXCHANGE)))
		return 0;
	g = nm_gp_gone(newdfd, new, &ro);
	if (!g)
		return 0;
	if (flags & RENAME_EXCHANGE) {
		*r = g < 0 ? g : 2;
		return 0;
	}
	if (g < 0)
		return g;
	if (nm_gp_ends_slash(old) || nm_gp_ends_slash(new)) {
		if (nm_gp_last_lookup(olddfd, old, &p))
			return -EACCES;
		dir = d_is_dir(p.dentry);
		path_put(&p);
		if (!dir)
			return -ENOTDIR;
	}
	return ro ? -EROFS : -EACCES;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
/* Kernel copies stand in for the user's two names when either is hidden. */
static int nm_gp_rename_user(int olddfd, const char __user *from, int newdfd,
			     const char __user *to, unsigned int flags)
{
	char *old = nm_gp_rename_flags_ok(flags) ? nm_gp_ucopy(from) : NULL;
	char *new = old ? nm_gp_ucopy(to) : NULL;
	char *fake = NULL, *fake_new = NULL;
	bool ro = false;
	mm_segment_t fs;
	int r = new ? nm_gp_gone(olddfd, old, &ro) : 0;
	int exist = r || !new ? 0 : nm_gp_rename_onto(olddfd, old, newdfd, new, flags, &r);

	if (r == 1) {
		fake = nm_gp_absent_str(old);
		r = fake ? 0 : -ENOENT;
	} else if (r == 2) {
		fake_new = nm_gp_absent_str(new);
		r = fake_new ? 0 : -ENOENT;
	}
	if (fake || fake_new) {
		fs = get_fs();
		set_fs(KERNEL_DS);
		r = (int)nm_rd_call(nm_gp_rd_rename.orig, (unsigned long)(long)olddfd,
				    (unsigned long)(fake ? fake : old), (unsigned long)(long)newdfd,
				    (unsigned long)(fake_new ? fake_new : new), flags);
		set_fs(fs);
	} else if (!r) {
		r = (int)nm_rd_call(nm_gp_rd_rename.orig, (unsigned long)(long)olddfd,
				    (unsigned long)from, (unsigned long)(long)newdfd,
				    (unsigned long)to, flags);
	}
	kfree(old);
	kfree(new);
	kfree(fake);
	kfree(fake_new);
	if (exist && r == -EEXIST)
		r = exist;
	return r;
}
#endif

/* A hidden old name is renamed as a name absent from its directory, so every check stock
 * makes before finding it missing still answers. */
static int nm_gp_rename_rd(int olddfd, struct filename *from, int newdfd, struct filename *to,
			   unsigned int flags)
{
	struct filename *fake, **swap;
	bool ro = false;
	int r = 0, exist = 0;

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
	if (nm_gp_rd_user(&nm_gp_rd_rename)) {
		r = nm_gp_rename_user(olddfd, (const char __user *)from, newdfd,
				      (const char __user *)to, flags);
		nm_rd_leave();
		return r;
	}
#endif
	if (!IS_ERR_OR_NULL(from) && NM_GP_KNAME(from) && nm_gp_rename_flags_ok(flags))
		r = nm_gp_gone(olddfd, from->name, &ro);
	if (!r && !IS_ERR_OR_NULL(from) && NM_GP_KNAME(from) && !IS_ERR_OR_NULL(to) &&
	    NM_GP_KNAME(to) && nm_gp_rename_flags_ok(flags))
		exist = nm_gp_rename_onto(olddfd, from->name, newdfd, to->name, flags, &r);
	if (r > 0) {
		swap = r == 1 ? &from : &to;
		fake = nm_gp_absent_name((*swap)->name);
		r = IS_ERR_OR_NULL(fake) ? -ENOENT : 0;
		if (!r) {
			nm_gp_putname(*swap);
			*swap = fake;
		}
	}
	if (r) {
		nm_gp_putname(from);
		nm_gp_putname(to);
	} else {
		r = (int)nm_rd_call(nm_gp_rd_rename.orig, (unsigned long)(long)olddfd,
				    (unsigned long)from, (unsigned long)(long)newdfd,
				    (unsigned long)to, flags);
		if (exist && r == -EEXIST)
			r = exist;
	}
	nm_rd_leave();
	return r;
}

/* open() follows a final symlink unless O_NOFOLLOW, or O_CREAT|O_EXCL, says not to. */
static unsigned int nm_gp_open_follow(const struct nm_gp_open_ctx *ctx)
{
	return ctx->oflags & O_NOFOLLOW ||
	       (ctx->oflags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) ? 0 : LOOKUP_FOLLOW;
}

/* A failed open the name rules missed (a relative name, a symlinked prefix): what it
 * answers when the walk stopped on something hidden. */
static struct file *nm_gp_open_stop(struct nm_gp_open_ctx *ctx, int dfd, const char *name,
				    struct file *f)
{
	long err = PTR_ERR(f);

	if (!IS_ERR(f) || ctx->hide || !name || dfd == INT_MIN || err == -ENOENT ||
	    nm_gp_errno_is_about_the_call(err))
		return f;
	if (err == -EISDIR && (ctx->oflags & O_CREAT) && nm_gp_ends_slash(name))
		return nm_gp_dir_hidden(dfd, name) ? ERR_PTR(-ENOENT) : f;
	if (!nm_gp_stop_hidden(dfd, name, NULL, nm_gp_open_follow(ctx)))
		return f;
	return ERR_PTR(nm_gp_fail_answer(ctx, err, NULL));
}

/* path_openat's dfd: an absolute name needs none, a relative one is the open syscall's own. */
static int nm_gp_open_dfd(const struct filename *fn)
{
	const struct pt_regs *u = task_pt_regs(current);

	if (fn->name[0] == '/')
		return AT_FDCWD;
	if (is_compat_task() || fn->uptr != (const char __user *)u->regs[1] ||
	    (u->syscallno != __NR_openat
#ifdef __NR_openat2
	     && u->syscallno != __NR_openat2
#endif
	     ))
		return INT_MIN;
	return (int)u->orig_x0;
}

/* fail_answer's EACCES where no inode told it the mount: the name does. */
static struct file *nm_gp_ro_answer(struct file *f, struct file *g, int dfd, const char *name)
{
	if (g != f && g == ERR_PTR(-EACCES) && IS_ERR(f) && name && dfd != INT_MIN &&
	    nm_gp_exists_err(dfd, name, LOOKUP_DIRECTORY) == -EROFS)
		return ERR_PTR(-EROFS);
	return g;
}

static struct file *nm_gp_filp_rd(int dfd, struct filename *pathname, const void *op)
{
	struct nm_gp_open_ctx ctx = {};
	struct file *f, *g;
	bool answer;

	answer = !nm_gp_open_decide(&ctx, IS_ERR_OR_NULL(pathname) ? NULL : pathname->name,
				    (const int *)op, NULL);
	f = (struct file *)nm_rd_call(nm_gp_rd_open.orig, (unsigned long)(long)dfd,
				      (unsigned long)pathname, (unsigned long)op, 0, 0);
	g = answer ? nm_gp_open_answer(&ctx, f) : f;
	if (g == f)
		g = nm_gp_open_stop(&ctx, dfd, ctx.name, f);
	g = nm_gp_ro_answer(f, g, dfd, ctx.name);
	nm_rd_leave();
	return g;
}

static struct file *nm_gp_pathat_rd(void *nd, const void *op, unsigned int flags)
{
	struct nm_gp_open_ctx ctx = { .lookup = flags };
	const struct filename *fn = nm_gp_nd_fn(nd);
	struct file *f, *g;
	bool answer;

	answer = !nm_gp_open_decide(&ctx, fn ? fn->name : NULL,
				    nm_gp_on_stack(op, sizeof(int)) ? op : NULL, nd);
	f = (struct file *)nm_rd_call(nm_gp_rd_open.orig, (unsigned long)nd, (unsigned long)op,
				      flags, 0, 0);
	if (nm_gp_pathat_retry(&ctx, (long)f)) {
		g = f;
	} else {
		g = answer ? nm_gp_open_answer(&ctx, f) : nm_gp_own_answer(&ctx, f);
		if (g == f && fn)
			g = nm_gp_open_stop(&ctx, nm_gp_open_dfd(fn), fn->name, f);
		if (fn)
			g = nm_gp_ro_answer(f, g, nm_gp_open_dfd(fn), fn->name);
	}
	nm_rd_leave();
	return g;
}

static bool nm_gp_filp_gate(struct pt_regs *regs)
{
	return regs->regs[1] && nm_gp_gate(regs);
}

static bool nm_gp_pathat_gate(struct pt_regs *regs)
{
	const void *nd = (const void *)regs->regs[0];

	if (!nm_gp_on_stack(nd, NM_GP_ND_INODE + sizeof(void *)))
		return false;
	if (READ_ONCE(nm_gp_nd_off) == -1)
		nm_gp_nd_learn(nd, (unsigned int)regs->regs[2]);
	return nm_gp_gate(regs);
}

/* In tree (ghost_tracer_hidden) a root tracer reads as TracerPid 0 to a hidden caller. */
static bool nm_gp_root_traced(struct task_struct *task)
{
	struct task_struct *tracer;
	bool root;

	rcu_read_lock();
	tracer = ptrace_parent(task);
	root = tracer && uid_eq(__task_cred(tracer)->uid, GLOBAL_ROOT_UID);
	rcu_read_unlock();
	return root;
}

static void nm_gp_zero_tracerpid(struct seq_file *m, size_t from)
{
	static const char key[] = "\nTracerPid:\t";
	size_t k = sizeof(key) - 1, i, d;

	for (i = from; i + k < m->count; i++) {
		if (memcmp(m->buf + i, key, k))
			continue;
		i += k;
		for (d = i; d < m->count && isdigit(m->buf[d]); d++)
			;
		if (d > i + 1 || (d > i && m->buf[i] != '0')) {
			m->buf[i] = '0';
			memmove(m->buf + i + 1, m->buf + d, m->count - d);
			m->count -= d - i - 1;
		}
		return;
	}
}

static struct nm_rd nm_gp_rd_status;

static int nm_gp_status_rd(struct seq_file *m, void *ns, void *pid, struct task_struct *task)
{
	size_t from = m->count;
	int r = (int)nm_rd_call(nm_gp_rd_status.orig, (unsigned long)m, (unsigned long)ns,
				(unsigned long)pid, (unsigned long)task, 0);

	if (!r && !seq_has_overflowed(m) && nm_gp_root_traced(task))
		nm_gp_zero_tracerpid(m, from);
	nm_rd_leave();
	return r;
}

static struct nm_rd nm_gp_rd_status = {
	.sym = "proc_pid_status", .wrapper = nm_gp_status_rd, .gate = nm_gp_gate,
};

static struct nm_rd nm_gp_rd_create = {
	.sym = "filename_create", .wrapper = nm_gp_create_rd, .gate = nm_gp_gate,
};
static struct nm_rd nm_gp_rd_unlink = {
	.sym = "do_unlinkat", .wrapper = nm_gp_unlink_rd, .gate = nm_gp_gate,
};
static struct nm_rd nm_gp_rd_rmdir = {
	.sym = "do_rmdir", .wrapper = nm_gp_rmdir_rd, .gate = nm_gp_gate,
};
static struct nm_rd nm_gp_rd_rename = {
	.sym = "do_renameat2", .wrapper = nm_gp_rename_rd, .gate = nm_gp_gate,
};

static const char * const nm_gp_upa_hosts[] = { "user_path_at_empty", "user_path_at" };
static const char * const nm_gp_mk_hosts[] = { "do_mkdirat", "user_path_create", "do_mknodat",
					       "do_symlinkat" };
static const char * const nm_gp_unl_hosts[] = { "__arm64_sys_unlinkat", "__do_sys_unlinkat" };
static const char * const nm_gp_ren_hosts[] = { "__arm64_sys_renameat2", "__arm64_sys_renameat",
						"__do_sys_renameat2" };

/* Armed only where the callers reach the out-of-line copy. */
static bool nm_gp_rd_try(struct nm_rd *rd, const char * const *hosts, size_t n)
{
	return (!n || nm_gp_reached(hosts, n, rd->sym)) && !nm_rd_arm(rd);
}

static bool nm_gp_rd_ready(void)
{
	if (nm_rd_init())
		return false;
	nm_gp_lookup_fn = nm_oot_lookup_opt("filename_lookup");
	nm_gp_getname_fn = nm_oot_lookup_opt("getname_kernel");
	nm_gp_putname_fn = nm_oot_lookup_opt("putname");
	if (nm_gp_lookup_fn && nm_gp_getname_fn && nm_gp_putname_fn)
		return true;
	pr_warn("nomount: ghost guard: filename_lookup %d, getname_kernel %d, putname %d in kallsyms; guards stay kretprobes.\n",
		!!nm_gp_lookup_fn, !!nm_gp_getname_fn, !!nm_gp_putname_fn);
	return false;
}

/* filename_lookup stays live for kern_path and linkat even where the lookup syscalls inline it. */
static bool nm_gp_rd_lookup_init(void)
{
	static const char * const kp[] = { "kern_path" };
	/* Asked before arming: bl rewrites these hosts' calls to filename_lookup. */
	bool kp_reach = nm_gp_reached(kp, 1, "filename_lookup");
	bool upa_reach = nm_gp_reached(nm_gp_upa_hosts, ARRAY_SIZE(nm_gp_upa_hosts),
				       "filename_lookup");
	bool fl = !nm_rd_arm(&nm_gp_rd_lookup);

	if (!fl || !kp_reach) {
		if (nm_rd_arm(&nm_gp_rd_kp))
			pr_warn("nomount: ghost guard: cannot redirect kern_path. connect() to a hidden unix path still answers as if it exists.\n");
		else
			nm_say("nomount: ghost guard: kern_path does not reach filename_lookup on this kernel; redirected it\n");
	}
	if (fl && upa_reach)
		return true;
	nm_gp_rd_upa.sym = nm_oot_lookup_opt("user_path_at_empty") ? "user_path_at_empty" :
								     "user_path_at";
	if (nm_rd_arm(&nm_gp_rd_upa))
		return false;
	nm_say("nomount: ghost guard: %s does not reach filename_lookup on this kernel; redirected it\n",
	       nm_gp_rd_upa.sym);
	return true;
}

static struct nm_rd * const nm_gp_rds[] = { &nm_gp_rd_open, &nm_gp_rd_lookup, &nm_gp_rd_upa,
					    &nm_gp_rd_kp, &nm_gp_rd_create, &nm_gp_rd_unlink,
					    &nm_gp_rd_rmdir, &nm_gp_rd_rename, &nm_gp_rd_status };
#define NM_GP_RD_NEW 5	/* create, unlink, rmdir, rename, status: no kretprobe behind them */
#endif

/* maxactive is the number of concurrent in-flight calls a kretprobe can shadow.
 * Past it the kernel increments rp->nmissed and runs NEITHER handler, so the
 * function returns unmodified and a hidden path resolves normally -- the guard
 * fails OPEN, and silently, because nmissed is only legible through
 * /sys/kernel/debug/kprobes/list, which is not mounted on a phone.
 *
 * So every entry handler here declines (returns 1) unless its return handler has
 * something to do, and an instance is held only by a hidden caller, or by a call
 * already known to be rewritten. That bound matters more than the pool size: a
 * caller that can park calls inside a probed function (a FIFO open with no
 * writer, an F_OFD_SETLKW wait) could otherwise drain any pool and switch the
 * guard off. None of the calls left holding an instance can be parked that way:
 * O_PATH opens never reach ->open, and a refused open is refused before it.
 *
 * 64 per core on an 8-core target is the budget for the hot probes: ~512 shadow
 * records of sizeof(struct kretprobe_instance) + data_size each, a few hundred KB
 * permanently allocated. The cold probes keep the smaller number: a mount table
 * is read rarely and mincore()/PAGEMAP_SCAN rarer still.
 */
#define NM_GP_MAXACTIVE_HOT  512
#define NM_GP_MAXACTIVE_COLD 64

/* The open check, the getattr guards and the socket guard as redirects: no per-call
 * instance, and under bl=1 their callers branch here without a trap. Each falls back to
 * its kprobe or kretprobe where it cannot arm. Arguments pass through untouched, so one
 * wrapper serves every arity these functions have across KMIs. */
static struct nm_rd nm_gp_rd_fopen;

static unsigned long nm_gp_fopen_rd(unsigned long a0, unsigned long a1, unsigned long a2,
				    unsigned long a3, unsigned long a4)
{
	struct file *file = (struct file *)a0;
	int err = file && !(file->f_flags & O_PATH) ? nm_gp_fopen_verdict(file) : 0;
	unsigned long r = err ? (unsigned long)(long)err :
				nm_rd_call(nm_gp_rd_fopen.orig, a0, a1, a2, a3, a4);

	nm_rd_leave();
	return r;
}

static struct nm_rd nm_gp_rd_fopen = { .wrapper = nm_gp_fopen_rd, .gate = nm_gp_gate };

static struct nm_rd nm_gp_rd_stat[3];

static unsigned long nm_gp_stat_through(struct nm_rd *rd, unsigned long a0, unsigned long a1,
					unsigned long a2, unsigned long a3, unsigned long a4)
{
	bool hide = nm_gp_stat_hide((const struct path *)a0);
	unsigned long r = nm_rd_call(rd->orig, a0, a1, a2, a3, a4);

	nm_rd_leave();
	return hide ? (unsigned long)(long)-ENOENT : r;
}

static unsigned long nm_gp_getattr_rd(unsigned long a0, unsigned long a1, unsigned long a2,
				      unsigned long a3, unsigned long a4)
{
	return nm_gp_stat_through(&nm_gp_rd_stat[0], a0, a1, a2, a3, a4);
}

static unsigned long nm_gp_getattr_nosec_rd(unsigned long a0, unsigned long a1,
					    unsigned long a2, unsigned long a3,
					    unsigned long a4)
{
	return nm_gp_stat_through(&nm_gp_rd_stat[1], a0, a1, a2, a3, a4);
}

static unsigned long nm_gp_inode_getattr_rd(unsigned long a0, unsigned long a1,
					    unsigned long a2, unsigned long a3,
					    unsigned long a4)
{
	return nm_gp_stat_through(&nm_gp_rd_stat[2], a0, a1, a2, a3, a4);
}

static struct nm_rd nm_gp_rd_stat[3] = {
	{ .sym = "vfs_getattr", .wrapper = nm_gp_getattr_rd, .gate = nm_gp_gate,
	  .entry = true },
	{ .sym = "vfs_getattr_nosec", .wrapper = nm_gp_getattr_nosec_rd, .gate = nm_gp_gate,
	  .entry = true },
	{ .sym = "security_inode_getattr", .wrapper = nm_gp_inode_getattr_rd, .gate = nm_gp_gate,
	  .entry = true },
};

static struct nm_rd nm_gp_rd_sock;

/* Six arguments up to 5.16, where int *error is a5. */
static unsigned long nm_gp_sock_rd(unsigned long a0, unsigned long a1, unsigned long a2,
				   unsigned long a3, unsigned long a4, unsigned long a5)
{
	bool hide = nm_gp_sock_hidden((const struct sockaddr_un *)a1, (int)a2);
	unsigned long r = nm_rd_call6(nm_gp_rd_sock.orig, a0, a1, a2, a3, a4, a5);

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
	if (hide)
		r = nm_gp_sock_refuse(r, (int *)a5);
#else
	if (hide)
		r = nm_gp_sock_refuse(r, NULL);
#endif
	nm_rd_leave();
	return r;
}

static struct nm_rd nm_gp_rd_sock = {
	.sym = "unix_find_other", .wrapper = nm_gp_sock_rd, .gate = nm_gp_gate,
};

/* nm_gp_krp[NM_GP_FILP] moves to path_openat where nm_gp_open_site() says so. */
#define NM_GP_FILP 0

static struct kretprobe nm_gp_krp[] = {
	{
		.kp.symbol_name = "do_filp_open",
		.entry_handler  = nm_gp_open_entry,
		.handler        = nm_gp_open_ret,
		.data_size      = sizeof(struct nm_gp_open_ctx),
		.maxactive      = NM_GP_MAXACTIVE_HOT,
	},
	{
		.kp.symbol_name = "user_path_at",
		.entry_handler  = nm_gp_upa_entry,
		.handler        = nm_gp_upa_ret,
		.data_size      = sizeof(struct nm_gp_upa_ctx),
		.maxactive      = NM_GP_MAXACTIVE_HOT,
	},
	{
		.kp.symbol_name = "vfs_getattr",
		.entry_handler  = nm_gp_stat_entry,
		.handler        = nm_gp_stat_ret,
		.data_size      = sizeof(struct nm_gp_ctx),
		.maxactive      = NM_GP_MAXACTIVE_HOT,
	},
	{
		.kp.symbol_name = "vfs_getattr_nosec",
		.entry_handler  = nm_gp_stat_entry,
		.handler        = nm_gp_stat_ret,
		.data_size      = sizeof(struct nm_gp_ctx),
		.maxactive      = NM_GP_MAXACTIVE_HOT,
	},
	{
		.kp.symbol_name = "security_inode_getattr",
		.entry_handler  = nm_gp_stat_entry,
		.handler        = nm_gp_stat_ret,
		.data_size      = sizeof(struct nm_gp_ctx),
		.maxactive      = NM_GP_MAXACTIVE_HOT,
	},
	{
		.kp.symbol_name = "unix_find_other",
		.entry_handler  = nm_gp_sock_entry,
		.handler        = nm_gp_sock_ret,
		.data_size      = sizeof(struct nm_gp_sock_ctx),
		.maxactive      = NM_GP_MAXACTIVE_COLD,
	},
};

#define NM_GP_UPA 1

/* The redirect tried before each kretprobe, indexed with nm_gp_krp. */
static struct nm_rd * const nm_gp_krp_rd[] = {
	NULL, NULL, &nm_gp_rd_stat[0], &nm_gp_rd_stat[1], &nm_gp_rd_stat[2], &nm_gp_rd_sock,
};

static struct kretprobe nm_gp_own = {
	.kp.symbol_name = "path_openat",
	.entry_handler  = nm_gp_own_entry,
	.handler        = nm_gp_own_ret,
	.data_size      = sizeof(struct nm_gp_open_ctx),
	.maxactive      = NM_GP_MAXACTIVE_HOT,
};
static bool nm_gp_own_armed;

static const char * const nm_gp_surface[] = {
	"an invisible-character path still opens a directory the plain name cannot",
	"a hidden path still resolves for access(), open() and getxattr()",
	"a hidden path still answers stat() instead of reporting it is absent",
	"a hidden path still answers stat() on the no-security path",
	"a hidden path answers EACCES instead of ENOENT when SELinux denies it",
	"a hidden abstract socket still answers connect() instead of refusing it",
};

static const char nm_gp_fopen_surface[] =
	"open() of a hidden file is refused only after it ran: O_TRUNC truncates and inotify names it";

/* Where a probed name is a static inline on some kernels, the out-of-line function the
 * inline forwards to, which is what kallsyms actually has there. Indexed with nm_gp_krp.
 *
 * user_path_at is the live case: include/linux/namei.h defines it as
 *
 *     static inline int user_path_at(int dfd, const char __user *name,
 *                                    unsigned flags, struct path *path)
 *     { return user_path_at_empty(dfd, name, flags, path, NULL); }
 *
 * on 5.4 through 6.6, and only android16-6.12 exports it as a real function. Without the
 * fallback, register_kretprobe returns -ENOENT on every earlier KMI and the broadest
 * ghost guard silently never arms -- access(), open(), readlink(), chmod, chown, rename,
 * truncate, utimes and the four *xattr path entry points all keep resolving hidden paths.
 *
 * Safe to share handlers because the first four arguments are identical and in the same
 * order, and nm_gp_upa_entry reads only regs[3] (struct path *, arg 4 on arm64).
 */
static const char * const nm_gp_alt[] = {
	NULL,			/* do_filp_open */
	"user_path_at_empty",	/* user_path_at */
	NULL,			/* vfs_getattr */
	NULL,			/* vfs_getattr_nosec */
	NULL,			/* security_inode_getattr */
	NULL,			/* unix_find_other */
};

static bool nm_gp_armed[ARRAY_SIZE(nm_gp_krp)];

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
/* The open and lookup guards become redirects; a kretprobe stays behind where they cannot. */
static void nm_gp_rd_init(enum nm_gp_open_site site, bool *open, bool *lookup, int *armed)
{
	static const char * const surface[NM_GP_RD_NEW] = {
		"mkdir, mknod, symlink and link onto a hidden name still answer EEXIST",
		"unlink() of a hidden name still answers as if it exists",
		"rmdir() of a hidden name still answers as if it exists",
		"rename() of a hidden name still answers as if it exists",
		"a root tracer still shows as TracerPid to a hidden app",
	};
	static const struct { const char * const *hosts; size_t n; } reach[NM_GP_RD_NEW] = {
		{ nm_gp_mk_hosts, ARRAY_SIZE(nm_gp_mk_hosts) },
		{ nm_gp_unl_hosts, ARRAY_SIZE(nm_gp_unl_hosts) },
		{ nm_gp_unl_hosts, ARRAY_SIZE(nm_gp_unl_hosts) },
		{ nm_gp_ren_hosts, ARRAY_SIZE(nm_gp_ren_hosts) },
		{ NULL, 0 },
	};
	bool ready = nm_gp_rd_ready();
	size_t i;

	if (ready) {
		bool filp = site == NM_GP_SITE_FILP;

		nm_gp_rd_open.sym = filp ? "do_filp_open" : "path_openat";
		nm_gp_rd_open.wrapper = filp ? (void *)nm_gp_filp_rd : (void *)nm_gp_pathat_rd;
		nm_gp_rd_open.gate = filp ? nm_gp_filp_gate : nm_gp_pathat_gate;
		*open = nm_gp_rd_try(&nm_gp_rd_open, NULL, 0);
		*lookup = nm_gp_rd_lookup_init();
		if (!*open || !*lookup)
			pr_warn("nomount: ghost guard: cannot redirect %s; a kretprobe guards it, and a thread flood can empty its pool.\n",
				!*open ? nm_gp_rd_open.sym : "user_path_at");
	}
	for (i = 0; i < NM_GP_RD_NEW; i++) {
		struct nm_rd *rd = nm_gp_rds[ARRAY_SIZE(nm_gp_rds) - NM_GP_RD_NEW + i];

		if (ready && nm_gp_rd_abi_known(rd) && nm_gp_rd_try(rd, reach[i].hosts, reach[i].n))
			(*armed)++;
		else
			pr_warn("nomount: ghost guard: cannot redirect %s. %s.\n", rd->sym, surface[i]);
	}
}
#endif

int nm_ghost_probes_init(void)
{
	size_t i, total = ARRAY_SIZE(nm_gp_krp) + ARRAY_SIZE(nm_gp_prio_rd) + 1;
	int armed = 0, dopen_rc = -ENOENT;
	enum nm_gp_fopen_mode mode;
	enum nm_gp_open_site site;
	bool live, rd_open = false, rd_lookup = false;

	/* A misindexed alias would probe an unrelated function with these handlers, which
	 * is worse than not probing at all. BUILD_BUG_ON rather than static_assert: the
	 * compile-test matrix reaches back to 4.9, and static_assert only arrived in 5.1.
	 */
	BUILD_BUG_ON(ARRAY_SIZE(nm_gp_alt) != ARRAY_SIZE(nm_gp_krp));
	BUILD_BUG_ON(ARRAY_SIZE(nm_gp_surface) != ARRAY_SIZE(nm_gp_krp));
	BUILD_BUG_ON(ARRAY_SIZE(nm_gp_krp_rd) != ARRAY_SIZE(nm_gp_krp));

	mode = nm_gp_fopen_scan();
	site = nm_gp_open_site();
	armed += nm_gp_prio_init();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	total += NM_GP_RD_NEW;
	nm_gp_rd_init(site, &rd_open, &rd_lookup, &armed);
#endif
	if (site != NM_GP_SITE_FILP) {
		nm_gp_krp[NM_GP_FILP].kp.symbol_name = "path_openat";
		nm_gp_krp[NM_GP_FILP].entry_handler = nm_gp_pathat_entry;
		nm_gp_krp[NM_GP_FILP].handler = nm_gp_pathat_ret;
	}
	for (i = 0; i < ARRAY_SIZE(nm_gp_krp); i++) {
		const char *want = nm_gp_krp[i].kp.symbol_name;
		int rc;

		if ((i == NM_GP_FILP && rd_open) || (i == NM_GP_UPA && rd_lookup)) {
			nm_gp_armed[i] = false;
			armed++;
			continue;
		}
		if (nm_gp_krp_rd[i] && !nm_rd_arm(nm_gp_krp_rd[i])) {
			nm_gp_armed[i] = false;
			armed++;
			continue;
		}
		rc = register_kretprobe(&nm_gp_krp[i]);

		/* do_filp_open still reaches every openat there, without the failure answers. */
		if (rc && i == NM_GP_FILP && site == NM_GP_SITE_PATHAT) {
			nm_gp_krp[i].kp.symbol_name = "do_filp_open";
			nm_gp_krp[i].kp.addr = NULL;
			nm_gp_krp[i].entry_handler = nm_gp_open_entry;
			nm_gp_krp[i].handler = nm_gp_open_ret;
			site = NM_GP_SITE_FILP;
			pr_warn("nomount: ghost guard: cannot probe path_openat (%d); probing do_filp_open, so a failed open of a concealed owner's file keeps its errno.\n",
				rc);
			rc = register_kretprobe(&nm_gp_krp[i]);
			want = nm_gp_krp[i].kp.symbol_name;
		}

		if (rc && nm_gp_alt[i]) {
			nm_gp_krp[i].kp.symbol_name = nm_gp_alt[i];
			rc = register_kretprobe(&nm_gp_krp[i]);
			if (rc)
				nm_gp_krp[i].kp.symbol_name = want;
			else
				nm_say("nomount: ghost guard: %s is inlined on this kernel; probed %s instead\n",
					want, nm_gp_alt[i]);
		}

		if (rc) {
			nm_gp_armed[i] = false;
			pr_warn("nomount: ghost guard: cannot probe %s (%d). %s.\n",
				want, rc, nm_gp_surface[i]);
			continue;
		}
		nm_gp_armed[i] = true;
		armed++;
	}

	if (site == NM_GP_SITE_FOLDED && (rd_open || nm_gp_armed[NM_GP_FILP]))
		nm_say("nomount: ghost guard: do_filp_open is folded into the open syscalls on this "
			"kernel; probed path_openat instead\n");
	if (mode != NM_GP_FOPEN_NONE) {
		nm_gp_rd_fopen.sym = mode == NM_GP_FOPEN_DOPEN ? "do_dentry_open" : "security_file_open";
		nm_gp_rd_fopen.at = mode == NM_GP_FOPEN_DOPEN ? (unsigned long)nm_gp_dopen.addr : 0;
		dopen_rc = nm_rd_arm(&nm_gp_rd_fopen);
		if (dopen_rc) {
			if (mode == NM_GP_FOPEN_CALLEE) {
				nm_gp_dopen.addr = NULL;
				nm_gp_dopen.symbol_name = "security_file_open";
			}
			dopen_rc = register_kprobe(&nm_gp_dopen);
			nm_gp_dopen_kp = !dopen_rc;
		}
		nm_gp_dopen_armed = !dopen_rc;
		if (nm_gp_dopen_armed && mode == NM_GP_FOPEN_DOPEN)
			nm_say("nomount: ghost guard: security_file_open is inlined on this kernel; "
				"probed do_dentry_open instead\n");
	}
	/* Plain opens are left to this guard only when it sees every one; otherwise
	 * do_filp_open refuses them after the fact, which leaks but never lets one through. */
	live = nm_gp_dopen_armed;
	if (live)
		armed++;
	else
		pr_warn("nomount: ghost guard: no probe-able open check on this kernel (mode %d, %d). %s.\n",
			mode, dopen_rc, nm_gp_fopen_surface);
	/* Where the open check is not live, the guard above holds every hidden open itself. */
	if (!rd_open && live && site != NM_GP_SITE_FILP && nm_gp_armed[NM_GP_FILP]) {
		int rc = register_kretprobe(&nm_gp_own);

		nm_gp_own_armed = !rc;
		if (rc)
			pr_warn("nomount: ghost guard: cannot probe path_openat twice (%d). A failed open of a concealed owner's file keeps its errno.\n",
				rc);
	}
	WRITE_ONCE(nm_gp_fopen_live, live);

	if (!armed) {
		pr_warn("nomount: ghost guards off: the existence cloak has no "
			"call sites on this kernel.\n");
		return -ENOENT;
	}

	nm_say("nomount: ghost guards active (%d/%zu surfaces)\n", armed, total);
	return 0;
}

void nm_ghost_probes_exit(void)
{
	size_t i;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	for (i = ARRAY_SIZE(nm_gp_rds); i--; )
		nm_rd_disarm(nm_gp_rds[i]);
#endif
	if (nm_gp_own_armed) {
		nm_gp_own_armed = false;
		unregister_kretprobe(&nm_gp_own);
	}
	WRITE_ONCE(nm_gp_fopen_live, false);
	if (nm_gp_dopen_armed) {
		nm_gp_dopen_armed = false;
		if (nm_gp_dopen_kp)
			unregister_kprobe(&nm_gp_dopen);
		nm_gp_dopen_kp = false;
	}
	nm_rd_disarm(&nm_gp_rd_fopen);
	for (i = 0; i < ARRAY_SIZE(nm_gp_krp); i++) {
		if (nm_gp_krp_rd[i])
			nm_rd_disarm(nm_gp_krp_rd[i]);
		if (!nm_gp_armed[i])
			continue;
		nm_gp_armed[i] = false;
		unregister_kretprobe(&nm_gp_krp[i]);
	}
	nm_gp_prio_exit();
}
