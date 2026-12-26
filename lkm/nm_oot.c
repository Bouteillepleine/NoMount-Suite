#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include "nm_oot.h"

#ifndef __nocfi
#define __nocfi
#endif

static unsigned long (*nm_kln)(const char *name);

/* The kprobe route on every kernel, not only 5.7 and newer.
 *
 * There used to be a second arm below 5.7 that took the address of
 * kallsyms_lookup_name directly, on the grounds that the export was still there
 * - 5.7 is where upstream removed it. That is not true of every tree: on
 * android-4.19-stable the function is defined in kernel/kallsyms.c and carries
 * no EXPORT_SYMBOL at all, so the module referenced a symbol that tree does not
 * export and could never have linked against a fully built 4.19. It went
 * unnoticed because the symbol gate read the ten names modpost prints before it
 * suppresses the rest, and this was never among them.
 *
 * Nothing is lost by dropping that arm. Every guard in this module is a kprobe,
 * so CONFIG_KPROBES is already a hard requirement rather than a nicety, and the
 * message below is the one a kernel without it already got.
 */
static int nm_bootstrap_kln(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    int ret = register_kprobe(&kp);

    if (ret < 0) {
        pr_err("nomount: cannot probe kallsyms_lookup_name (%d). "
               "This build needs CONFIG_KPROBES=y to resolve the kernel "
               "functions the engine calls but the kernel does not export.\n",
               ret);
        return ret;
    }
    nm_kln = (void *)kp.addr;
    unregister_kprobe(&kp);
    return nm_kln ? 0 : -ENOENT;
}

/* nm_kln points at the function body, which CFI_CLANG on 5.10/5.15 rejects with a panic. */
noinline __nocfi unsigned long nm_oot_lookup_opt(const char *name)
{
    if (!nm_kln && nm_bootstrap_kln() < 0)
        return 0;

    return nm_kln(name);
}

unsigned long nm_oot_lookup(const char *name)
{
    unsigned long addr = nm_oot_lookup_opt(name);

    /* What the caller DOES about it, not what an absent symbol might mean in general.
     * This used to say "the module cannot load against this build", which is not what
     * happens: the one caller (nm_hide.c, module_mutex) warns and carries on, so the
     * module loads and simply stays listed in /proc/modules. A log line asserting a
     * failure the code then does not take is worse than no line -- it sends whoever
     * reads it looking for an insmod error that never occurred. */
    if (!addr)
        pr_err("nomount: kernel symbol '%s' not found in kallsyms; the guard that "
               "needs it will say what it is giving up.\n", name);
    return addr;
}

#if defined(FMODE_FSNOTIFY_MASK) && !defined(__FMODE_NONOTIFY)
static unsigned long nm_dont_fn, nm_alloc_fn, nm_vopen_fn;

/* Not exported, so no indirect caller is promised: take a target only with a landing pad
 * (bti c / bti jc / paciasp / pacibsp). */
static unsigned long nm_oot_callable(const char *name)
{
    unsigned long fn = nm_oot_lookup_opt(name);
#ifdef CONFIG_ARM64_BTI_KERNEL
    if (fn) {
        u32 insn = *(u32 *)fn;

        if (insn != 0xd503245f && insn != 0xd50324df &&
            insn != 0xd503233f && insn != 0xd503237f &&
            insn != 0xf800865e)
            fn = 0;
    }
#endif
    return fn;
}

void nm_oot_quiet_init(void)
{
    nm_dont_fn = nm_oot_callable("dentry_open_nonotify");
    if (nm_dont_fn)
        return;
    /* Its one caller is fanotify, so an LTO build can inline it away; its body is these two. */
    nm_alloc_fn = nm_oot_callable("alloc_empty_file");
    nm_vopen_fn = nm_oot_callable("vfs_open");
    if (!nm_alloc_fn || !nm_vopen_fn)
        pr_warn("nomount: open guard: no dentry_open_nonotify, alloc_empty_file or vfs_open in "
                "kallsyms - the engine's own stock opens are staying visible to inotify\n");
}

noinline __nocfi struct file *nm_oot_open_quiet(const struct path *p, int flags,
                                                const struct cred *cred)
{
    struct file *f;
    int err;

    if (nm_dont_fn)
        return ((struct file *(*)(const struct path *, int, const struct cred *))nm_dont_fn)(
            p, flags, cred);
    if (nm_alloc_fn && nm_vopen_fn) {
        f = ((struct file *(*)(int, const struct cred *))nm_alloc_fn)(flags, cred);
        if (IS_ERR(f))
            return f;
        file_set_fsnotify_mode(f, FMODE_NONOTIFY);
        err = ((int (*)(const struct path *, struct file *))nm_vopen_fn)(p, f);
        if (err) {
            fput(f);
            return ERR_PTR(err);
        }
        return f;
    }
    /* A failed open still has its close reported, with no open before it: ask the O_DIRECT
     * question of a plain open instead. */
    if (flags & O_DIRECT) {
        f = dentry_open(p, flags & ~O_DIRECT, cred);
        if (IS_ERR(f))
            return f;
        file_set_fsnotify_mode(f, FMODE_NONOTIFY);
        if (!(f->f_mode & FMODE_CAN_ODIRECT)) {
            fput(f);
            return ERR_PTR(-EINVAL);
        }
        fput(f);
    }
    f = dentry_open(p, flags, cred);
    if (!IS_ERR(f))
        file_set_fsnotify_mode(f, FMODE_NONOTIFY);
    return f;
}
#endif

#ifdef NM_FMODE_AT_LOAD
#define NM_FM(bit) ((__force fmode_t)(1U << (bit)))
fmode_t nm_fm_nonotify = NM_FM(26), nm_fm_nonotify_mask = NM_FM(26), nm_fm_backing = NM_FM(25);

/* An open copies its no-notify flag into f_mode and drops the other bits up there. */
void nm_oot_fmode_init(void)
{
    struct path root;
    struct file *f;

    if (kern_path("/", 0, &root))
        return;
    f = dentry_open(&root, O_RDONLY | O_DIRECTORY | (__force int)NM_FM(25), current_cred());
    path_put(&root);
    if (IS_ERR(f))
        return;
    if (f->f_mode & NM_FM(25)) {
        nm_fm_nonotify = NM_FM(25);
        nm_fm_nonotify_mask = NM_FM(25) | NM_FM(26);
        nm_fm_backing = NM_FM(24);
    }
    fput(f);
}
#endif
