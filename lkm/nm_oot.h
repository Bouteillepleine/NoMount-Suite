#ifndef _NM_OOT_H
#define _NM_OOT_H

#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/version.h>

/* Loud: logs when the symbol is absent. One caller -- nm_hide.c, for module_mutex. */
unsigned long nm_oot_lookup(const char *name);

/* Same lookup, without the error log: for a symbol a guard can do without.
 * Two callers -- pagemap_pte_hole and __arm64_sys_statmount, both NULL-guarded. */
unsigned long nm_oot_lookup_opt(const char *name);

#include <linux/fs.h>

#if defined(FMODE_FSNOTIFY_MASK) && !defined(__FMODE_NONOTIFY)
/* dentry_open_nonotify(), or its body from alloc_empty_file() + vfs_open(), where kallsyms
 * has them; else dentry_open() with fsnotify turned off after it, which reports the open. */
void nm_oot_quiet_init(void);
struct file *nm_oot_open_quiet(const struct path *p, int flags, const struct cred *cred);
#else
static inline void nm_oot_quiet_init(void) { }
#endif

/* 6.12.122 moved FMODE_NONOTIFY and FMODE_BACKING down a bit within the KMI, and put
 * FMODE_NONOTIFY_PERM where the first was. One module serves both, so it asks at load. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
#define NM_FMODE_AT_LOAD 1
extern fmode_t nm_fm_nonotify, nm_fm_nonotify_mask, nm_fm_backing;
void nm_oot_fmode_init(void);

static inline const struct path *nm_file_user_path(struct file *f)
{
	return f->f_mode & nm_fm_backing ? backing_file_user_path(f) : &f->f_path;
}
#else
static inline void nm_oot_fmode_init(void) { }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
#define nm_file_user_path(f) file_user_path(f)
#endif
#endif

/* Two declarations used to live here that nothing used.
 *
 *   nm_oot_resolve_all()  -- named as if it resolved a set of symbols at init. It only
 *                            bootstrapped the kallsyms lookup and returned 0; no caller,
 *                            ever, in this tree or the kernel one.
 *   NM_SYM(name,...)      -- declared `extern ret (*nm_p_<name>)` plus an inline wrapper,
 *                            for a table of pre-resolved function pointers. No file ever
 *                            invoked it and nm_oot.c defines no nm_p_* pointer, so the
 *                            first use would have been a link error naming a symbol that
 *                            was never going to exist -- with nothing here to say the
 *                            mechanism was only ever a sketch.
 *
 * Deleted rather than kept "in case": the two lookups above ARE the boundary, and
 * declarations implying a resolver that does not exist made this header read like more
 * than it is. If a pre-resolved table is ever wanted, write it then, against a caller.
 */

#endif
