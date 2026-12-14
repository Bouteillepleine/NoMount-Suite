#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/err.h>
#include <linux/fs.h>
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

#ifdef FMODE_FSNOTIFY_MASK
static unsigned long nm_dont_fn;

void nm_oot_quiet_init(void)
{
    unsigned long fn = nm_oot_lookup_opt("dentry_open_nonotify");
#ifdef CONFIG_ARM64_BTI_KERNEL
    /* Not exported, so no indirect caller is promised: take it only with a landing pad
     * (bti c / bti jc / paciasp / pacibsp). */
    if (fn) {
        u32 insn = *(u32 *)fn;

        if (insn != 0xd503245f && insn != 0xd50324df &&
            insn != 0xd503233f && insn != 0xd503237f)
            fn = 0;
    }
#endif
    nm_dont_fn = fn;
}

noinline __nocfi struct file *nm_oot_open_quiet(const struct path *p, int flags,
                                                const struct cred *cred)
{
    struct file *f;

    if (nm_dont_fn)
        return ((struct file *(*)(const struct path *, int, const struct cred *))nm_dont_fn)(
            p, flags, cred);
    f = dentry_open(p, flags, cred);
    if (!IS_ERR(f))
        file_set_fsnotify_mode(f, FMODE_NONOTIFY);
    return f;
}
#endif
