/* Three readers of an engine inode's raw size the in-tree build patches and this module cannot:
 * a byte-range lock from the end of a file (fs/locks.c, l_whence = SEEK_END reads i_size),
 * FIOQSIZE (fs/ioctl.c, inode_get_bytes()) and FIONREAD (fs/ioctl.c, i_size - f_pos). An engine inode is shared by callers served
 * different files, so both answered the module copy's size to a caller served the stock one:
 * hosts was 56 bytes by stat and 2,033,224 by F_GETLK.
 *
 * The answers come from nm_raw_eof() and nm_raw_bytes() in the engine, which read sizes the
 * engine already holds and never sleep, so they can run in a kprobe handler.
 *
 * The lock probes sit on fcntl_getlk() and fcntl_setlk(), globals on every KMI (the function
 * that does the conversion, flock_to_posix_lock(), is inlined on Google's GKI builds), and
 * rewrite SEEK_END to SEEK_SET plus the caller's size before the range is computed. F_GETLK
 * hands the struct back unchanged when nothing conflicts, and stock leaves l_whence = SEEK_END
 * and the caller's l_start there, so its return handler puts those back; a conflict has been
 * written over them in SEEK_SET form, as stock writes it. F_SETLK copies nothing back.
 *
 * FIONREAD on a regular file is answered inline in do_vfs_ioctl(), which is inlined into the
 * ioctl syscall itself on the GKI builds measured, so the probe sits on the syscall: its entry
 * declines every command but FIONREAD on a file whose raw size is not the caller's, and the
 * caller's int gets only the size of the file it is served (nm_sp_ioctl_entry has how).
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/sched.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <asm/futex.h>
#include <asm/ioctls.h>

#include "nm_hide.h"
#include "nm_size_probes.h"
#include "nm_engine.h"
#include "nm_ghost_probes.h"

struct nm_sp_lock_ctx {
	struct flock *l;
	short whence;
	loff_t start;
	loff_t len;
	bool getlk;
	bool overflow;
};

struct nm_sp_bytes_ctx {
	bool set;
	loff_t bytes;
};

struct nm_sp_fionread_ctx {
	unsigned int fd;
	int __user *uptr;
	struct pt_regs *u;
	int v;
};

/* The struct flock do_fcntl() and the compat path copy in is a local: anything else means
 * this kernel's fcntl_getlk() or fcntl_setlk() is not the function this was written against. */
static bool nm_sp_on_task_stack(const void *p)
{
	unsigned long base = (unsigned long)current->stack;
	unsigned long addr = (unsigned long)p;

	return base && addr >= base && addr + sizeof(struct flock) <= base + THREAD_SIZE;
}

/* fcntl_getlk(struct file *, unsigned int cmd, struct flock *) and
 * fcntl_setlk(unsigned int fd, struct file *, unsigned int cmd, struct flock *), 5.10-6.18. */
static int nm_sp_lock_entry_at(struct kretprobe_instance *ri, struct pt_regs *regs,
			       int file_reg, int flock_reg, bool getlk)
{
	struct nm_sp_lock_ctx *ctx = (struct nm_sp_lock_ctx *)ri->data;
	struct file *filp = (struct file *)regs->regs[file_reg];
	struct flock *l = (struct flock *)regs->regs[flock_reg];
	loff_t eof;

	ctx->l = NULL;
	ctx->getlk = getlk;
	ctx->overflow = false;
	/* Nothing to rewrite holds no instance: an F_OFD_SETLKW parked on a lock of the
	 * caller's own would otherwise keep one for as long as it waits. */
	if (!filp || !nm_sp_on_task_stack(l) || l->l_whence != SEEK_END)
		return 1;
	if (!nm_raw_eof(filp, &eof))
		return 1;
	ctx->l = l;
	ctx->whence = l->l_whence;
	ctx->start = l->l_start;
	ctx->len = l->l_len;
	if (l->l_start > 0 && eof > OFFSET_MAX - l->l_start) {
		/* Stock overflows here from the caller's size. Measured from the raw size it may
		 * not, so ask for a range that does: its end check answers EOVERFLOW. */
		ctx->overflow = true;
		l->l_whence = SEEK_SET;
		l->l_start = OFFSET_MAX;
		l->l_len = 2;
		return 0;
	}
	l->l_whence = SEEK_SET;
	l->l_start += eof;
	return 0;
}

static int nm_sp_getlk_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return nm_sp_lock_entry_at(ri, regs, 0, 2, true);
}

static int nm_sp_setlk_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return nm_sp_lock_entry_at(ri, regs, 1, 3, false);
}

static int nm_sp_lock_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_sp_lock_ctx *ctx = (struct nm_sp_lock_ctx *)ri->data;

	if (ctx->l && (ctx->overflow || !ctx->getlk || ctx->l->l_type == F_UNLCK)) {
		ctx->l->l_whence = ctx->whence;
		ctx->l->l_start = ctx->start;
		ctx->l->l_len = ctx->len;
	}
	return 0;
}

static int nm_sp_bytes_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_sp_bytes_ctx *ctx = (struct nm_sp_bytes_ctx *)ri->data;
	const struct inode *inode = (const struct inode *)regs->regs[0];

	ctx->set = inode && nm_raw_bytes(inode, &ctx->bytes);
	return ctx->set ? 0 : 1;
}

static int nm_sp_bytes_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_sp_bytes_ctx *ctx = (struct nm_sp_bytes_ctx *)ri->data;

	if (ctx->set)
		regs->regs[0] = (unsigned long)ctx->bytes;
	return 0;
}

/* __arm64_sys_ioctl(const struct pt_regs *regs) and its compat twin: the syscall's own
 * registers are behind x0.
 *
 * Rewriting after the kernel's put_user() left the module copy's size in user memory for
 * the length of the return path, where a thread spinning on the int could read it. So the
 * served value is decided here, and if the caller's int is present and writable (probed with
 * faults off; a handler cannot fault a page in) the syscall's argument is nulled: the
 * kernel's put_user() then fails without writing, and the return handler puts the argument
 * back and writes the one value stock would. An int that is not present, or whose page is
 * still copy-on-write, falls back to the rewrite after the fact, where the kernel's own write
 * has faulted it in.
 */
/* Swapping the int for itself faults where a write would and changes nothing. */
static int nm_sp_int_writable(int __user *p)
{
	u32 was, now;
	int err;

	pagefault_disable();
	err = get_user(was, (u32 __user *)p);
	if (!err && IS_ALIGNED((unsigned long)p, sizeof(u32)))
		err = futex_atomic_cmpxchg_inatomic(&now, (u32 __user *)p, was, was);
	pagefault_enable();
	return err;
}

static int nm_sp_ioctl_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_sp_fionread_ctx *ctx = (struct nm_sp_fionread_ctx *)ri->data;
	struct pt_regs *u = (struct pt_regs *)regs->regs[0];
	struct file *f;
	loff_t eof;
	bool ours;

	if (!u || (unsigned int)u->regs[1] != FIONREAD)
		return 1;
	ctx->fd = (unsigned int)u->regs[0];
	ctx->uptr = (int __user *)u->regs[2];
	ctx->u = NULL;
	f = fget(ctx->fd);
	if (!f)
		return 1;
	ours = S_ISREG(file_inode(f)->i_mode) && nm_raw_eof(f, &eof);
	if (ours)
		ctx->v = (int)(eof - f->f_pos);
	fput(f);
	if (!ours)
		return 1;
	if (!nm_sp_int_writable(ctx->uptr)) {
		ctx->u = u;
		u->regs[2] = 0;
	}
	return 0;
}

static int nm_sp_ioctl_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nm_sp_fionread_ctx *ctx = (struct nm_sp_fionread_ctx *)ri->data;
	struct file *f;
	loff_t eof;
	int v, err;

	if (ctx->u) {
		ctx->u->regs[2] = (unsigned long)ctx->uptr;
		/* Anything but the NULL fault (an LSM refusal, a closed fd) is stock's answer,
		 * and stock wrote nothing for it. A read-only int stays EFAULT, as stock. */
		if ((long)regs_return_value(regs) != -EFAULT)
			return 0;
		pagefault_disable();
		err = put_user(ctx->v, ctx->uptr);
		pagefault_enable();
		if (!err)
			regs->regs[0] = 0;
		return 0;
	}
	if (regs_return_value(regs) != 0)
		return 0;
	f = fget(ctx->fd);
	if (!f)
		return 0;
	if (S_ISREG(file_inode(f)->i_mode) && nm_raw_eof(f, &eof)) {
		v = (int)(eof - f->f_pos);
		/* The kernel's put_user() just touched this word, so it is mapped; with faults
		 * off a vanished page fails instead of sleeping, and the kernel's answer stays.
		 * put_user() is inline on every version and imports nothing, unlike
		 * copy_to_user_nofault() (not exported by GKI) and __arch_copy_to_user(). */
		pagefault_disable();
		err = put_user(v, ctx->uptr);
		pagefault_enable();
		(void)err;
	}
	fput(f);
	return 0;
}

static struct kretprobe nm_sp_krp[] = {
	{
		.kp.symbol_name = "fcntl_getlk",
		.entry_handler  = nm_sp_getlk_entry,
		.handler        = nm_sp_lock_ret,
		.data_size      = sizeof(struct nm_sp_lock_ctx),
		.maxactive      = 64,
	},
	{
		.kp.symbol_name = "fcntl_setlk",
		.entry_handler  = nm_sp_setlk_entry,
		.handler        = nm_sp_lock_ret,
		.data_size      = sizeof(struct nm_sp_lock_ctx),
		.maxactive      = 64,
	},
	{
		.kp.symbol_name = "inode_get_bytes",
		.entry_handler  = nm_sp_bytes_entry,
		.handler        = nm_sp_bytes_ret,
		.data_size      = sizeof(struct nm_sp_bytes_ctx),
		.maxactive      = 64,
	},
	{
		.kp.symbol_name = "__arm64_sys_ioctl",
		.entry_handler  = nm_sp_ioctl_entry,
		.handler        = nm_sp_ioctl_ret,
		.data_size      = sizeof(struct nm_sp_fionread_ctx),
		.maxactive      = 64,
	},
	{
		.kp.symbol_name = "__arm64_compat_sys_ioctl",
		.entry_handler  = nm_sp_ioctl_entry,
		.handler        = nm_sp_ioctl_ret,
		.data_size      = sizeof(struct nm_sp_fionread_ctx),
		.maxactive      = 64,
	},
};

static const char *const nm_sp_surface[] = {
	"F_GETLK from SEEK_END is measured from the module copy's size",
	"F_SETLK from SEEK_END is measured from the module copy's size",
	"FIOQSIZE reports the module copy's bytes",
	"FIONREAD reports the module copy's size",
	"FIONREAD from 32-bit callers reports the module copy's size",
};
static bool nm_sp_armed[ARRAY_SIZE(nm_sp_krp)];
#define NM_SP_LOCKS 2	/* nm_sp_krp[0] and [1]: fcntl_getlk, fcntl_setlk */
#define NM_SP_BYTES 2	/* nm_sp_krp[2]: inode_get_bytes */

/* fcntl_getlk() and fcntl_setlk() are globals, yet LTO can still fold one into the fcntl
 * syscall: the OPlus android13-5.15 kernel keeps the call to fcntl_getlk and inlines
 * fcntl_setlk, whose probe then sees only 32-bit callers. The range is checked inside the
 * syscall before anything probe-able runs, so that is reported rather than covered. */
static bool nm_sp_lock_reached(const char *fn)
{
	const char * const callee[] = { fn, "do_fcntl" };
	unsigned long at, m = nm_gp_calls("__arm64_sys_fcntl", callee, ARRAY_SIZE(callee), &at);

	if (!at || (m & 1))
		return true;
	return (m & 2) && (nm_gp_calls("do_fcntl", callee, 1, NULL) & 1);
}

/* inode_get_bytes() is small enough for LTO to copy into ioctl_fioqsize(), and the probe on
 * the global then never sees FIOQSIZE. Unknown when kallsyms has none of the callers. */
static bool nm_sp_bytes_reached(void)
{
	static const char * const hosts[] = { "ioctl_fioqsize", "do_vfs_ioctl", "__arm64_sys_ioctl" };
	static const char * const callee[] = { "inode_get_bytes" };
	unsigned long at;
	bool seen = false;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(hosts); i++) {
		if (nm_gp_reaches(hosts[i], callee, 1, &at) & 1)
			return true;
		seen |= at != 0;
	}
	return !seen;
}

int nm_size_probes_init(void)
{
	size_t i;
	int armed = 0;

	BUILD_BUG_ON(ARRAY_SIZE(nm_sp_surface) != ARRAY_SIZE(nm_sp_krp));

	for (i = 0; i < ARRAY_SIZE(nm_sp_krp); i++) {
		int rc = register_kretprobe(&nm_sp_krp[i]);

		if (rc) {
			pr_warn("nomount: size guard: cannot probe %s (%d): %s.\n",
				nm_sp_krp[i].kp.symbol_name, rc, nm_sp_surface[i]);
			continue;
		}
		nm_sp_armed[i] = true;
		armed++;
	}
	for (i = 0; i < NM_SP_LOCKS; i++)
		if (nm_sp_armed[i] && !nm_sp_lock_reached(nm_sp_krp[i].kp.symbol_name))
			pr_warn("nomount: size guard: %s is inlined into the fcntl syscall on this kernel: %s.\n",
				nm_sp_krp[i].kp.symbol_name, nm_sp_surface[i]);
	if (nm_sp_armed[NM_SP_BYTES] && !nm_sp_bytes_reached())
		pr_warn("nomount: size guard: inode_get_bytes is inlined into the ioctl path on this kernel: %s.\n",
			nm_sp_surface[NM_SP_BYTES]);
	return armed ? 0 : -ENOENT;
}

void nm_size_probes_exit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nm_sp_krp); i++) {
		if (!nm_sp_armed[i])
			continue;
		nm_sp_armed[i] = false;
		unregister_kretprobe(&nm_sp_krp[i]);
	}
}
