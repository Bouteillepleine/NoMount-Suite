/* Android uid classes, shared with lkm/ghost.c, which defines NM_UIDCLASS_ONLY to take
 * this block alone. Here rather than in a header of its own because builders copy
 * exactly nomount.c and nomount.h into fs/. */
#ifndef _NM_UIDCLASS_H
#define _NM_UIDCLASS_H

#include <linux/compiler.h>
#include <linux/types.h>

#define NM_PER_USER_RANGE   100000
#define NM_APPZYGOTE_START  90000
#define NM_APPZYGOTE_END    98999
#define NM_ISOLATED_START   99000
#define NM_ISOLATED_END     99999

#define NM_SDKSANDBOX_START 20000
#define NM_SDKSANDBOX_END   29999
#define NM_SDKSANDBOX_OFF   10000

/* An SDK-sandbox uid counts as its app. */
static __always_inline unsigned int nm_appid_of(unsigned int uid)
{
    unsigned int appid = uid % NM_PER_USER_RANGE;

    if (appid >= NM_SDKSANDBOX_START && appid <= NM_SDKSANDBOX_END)
        appid -= NM_SDKSANDBOX_OFF;
    return appid;
}

static __always_inline bool nm_uid_is_appzygote(unsigned int uid)
{
    unsigned int appid = uid % NM_PER_USER_RANGE;

    return appid >= NM_APPZYGOTE_START && appid <= NM_APPZYGOTE_END;
}

static __always_inline bool nm_uid_is_isolated(unsigned int uid)
{
    unsigned int appid = uid % NM_PER_USER_RANGE;

    return appid >= NM_ISOLATED_START && appid <= NM_ISOLATED_END;
}

#endif /* _NM_UIDCLASS_H */

#if !defined(_LINUX_NOMOUNT_H) && !defined(NM_UIDCLASS_ONLY)
#define _LINUX_NOMOUNT_H

#include <linux/types.h>
#include <linux/idr.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/atomic.h>
#include <linux/seqlock.h>
#include <linux/file.h>
#include <net/sock.h>
#include <net/genetlink.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include <linux/jump_label.h>
#include <linux/exportfs.h>

/* A macro through 6.12, an enum constant on 6.18, where #ifdef is false. */
#if defined(DCACHE_DONTCACHE) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#define NM_HAVE_DONTCACHE 1
#else
#define NM_HAVE_DONTCACHE 0
#endif

#define NM_MODULE_VERSION "1.36.16"

#define NOMOUNT_VERSION    36
#define NOMOUNT_HASH_BITS  12
#define NM_FLAG_IS_DIR      (1 << 0)
#define NM_FLAG_VIRTUAL_DIR (1 << 1)
#define NM_FLAG_WHITEOUT    (1 << 2)
#define NM_FLAG_HAVE_TIMES  (1 << 3)
#define NM_FLAG_OVL_INO     (1 << 4)
#define NM_FLAG_SHADOWS_STOCK (1 << 5)
#define NM_FLAG_PUBLIC      (1 << 6)
#define NM_FLAG_STOCK_ONLY  (1 << 7)
#define NM_FLAG_HAVE_VOWN   (1 << 8)
#define NM_FLAG_UID_SCOPED  (1 << 9)  /* derived, never accepted from userspace */
#define NM_FLAGS_USER_MASK  (NM_FLAG_WHITEOUT | NM_FLAG_PUBLIC)
#define NM_CTX_MAX          96
#define NM_DENY_MAX         8   /* excluded appids per rule */

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 12, 0)
#define kvzalloc(size, flags) kzalloc((size), (flags))
#define kvmalloc(size, flags) kmalloc((size), (flags))
#define kvmalloc_array(n, size, flags) kmalloc_array((n), (size), (flags))
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 18, 0)
#define kvcalloc(n, size, flags) kcalloc((n), (size), (flags))
#endif

#define NM_BTIME_DECL(x) struct timespec64 x __maybe_unused = {0}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#define NM_BTIME_COPY(d, s) ((d) = (s))
#else
#define NM_BTIME_COPY(d, s) ((void)0)
#endif

#define NM_CAP_FSYNC        (1 << 0)
#define NM_CAP_ODIRECT      (1 << 1)
#define NM_CAP_THPMAP       (1 << 2)
#define NM_CAP_IOCTL        (1 << 3)
#define NM_CAP_NOWAIT       (1 << 4)
#define NM_CAP_DONTCACHE    (1 << 5)
#define NM_CAP_SETFL_DIO    (1 << 6)
#define NM_CAP_KNOWN        (1 << 7)
#define NM_CAP_DIO_EOF      (1 << 8)
#define NM_CAP_DIO_INLINE   (1 << 9)

#define NM_LOG_TAG "NoMount: "

#ifdef NOMOUNT_DEBUG
#define nm_debug(fmt, ...) printk(KERN_DEBUG NM_LOG_TAG "[DEBUG] " fmt, ##__VA_ARGS__)
#define nm_info(fmt, ...)  printk(KERN_INFO NM_LOG_TAG fmt, ##__VA_ARGS__)
#else
#define nm_debug(fmt, ...) no_printk(NM_LOG_TAG "[DEBUG] " fmt, ##__VA_ARGS__)
#define nm_info(fmt, ...)  no_printk(NM_LOG_TAG fmt, ##__VA_ARGS__)
#endif
#define nm_warn(fmt, ...) printk(KERN_WARNING NM_LOG_TAG "[WARN] " fmt, ##__VA_ARGS__)
#define nm_err(fmt, ...)  printk(KERN_ERR NM_LOG_TAG "[ERROR] " fmt, ##__VA_ARGS__)
#define nm_warn_once(fmt, ...) printk_once(KERN_WARNING NM_LOG_TAG "[WARN] " fmt, ##__VA_ARGS__)

static DEFINE_HASHTABLE(nomount_rules_ht, NOMOUNT_HASH_BITS);
static LIST_HEAD(nomount_sb_list);
static DEFINE_IDR(nomount_uid_idr);
static DEFINE_MUTEX(nomount_write_mutex);

#define nm_get_vpath(rule) ((rule)->paths)
#define nm_get_rpath(rule) ((rule)->paths + (rule)->v_len + 1)

/* `rcu`: these are freed from nomount_hijacked_destroy_inode(), and only ever via
 * call_rcu(). An RCU path walk can call ->permission on an inode it holds no reference
 * to, so the copy has to outlive a grace period even though the inode it belonged to is
 * already gone. Before this they were never freed at all: the only teardown,
 * nomount_restore_dir_node(), clears dir_node and iput()s the inode, which is correct
 * while the inode lives -- i_op cannot be put back -- but orphans both objects once it
 * is evicted. Half a kilobyte per injected directory, per clear-and-reapply cycle,
 * unreclaimable for the uptime because the module pins itself. */
struct nm_iop {
    struct inode_operations fake_iop;
    const struct inode_operations *orig_iop;
    struct nomount_dir_node *dir_node;
    struct rcu_head rcu;
};

struct nm_fop {
    struct file_operations fake_fop;
    const struct file_operations *orig_fop;
    struct nomount_dir_node *dir_node;
    struct rcu_head rcu;
};

struct nm_sop {
    struct super_operations fake_sop;
    const struct super_operations *orig_sop;
    const struct xattr_handler **orig_xattr;
    const struct xattr_handler **fake_xattr;
    const struct export_operations *orig_export;
    struct export_operations fake_export;
    struct super_block *sb;
    struct rcu_head rcu;
    struct list_head list;
};

struct nm_dsnap;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
#include <linux/fileattr.h>
#define NM_HAVE_FILEATTR 1
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
typedef struct file_kattr nm_fattr_t;
#else
typedef struct fileattr nm_fattr_t;
#endif
#endif

/* A rule's uid scope, carried onto the inode it serves: one dentry is shared by every
 * caller, so who is served what has to be decided per caller from the inode, not by
 * invalidating the dentry (which shows every process mapping it "(deleted)"). */
struct nm_scope_copy {
    unsigned int uid;
    unsigned int uid_end;
    unsigned int deny[NM_DENY_MAX];
    u8 deny_n;
};

/* A stock inode's fileattr answer, kept for an inode that has no stock counterpart to
 * forward to. Two answers, because overlayfs gates FSGETXATTR and GETFLAGS differently
 * (ovl_security_fileattr keys on fsx_valid): [0] for GETFLAGS, [1] for FSGETXATTR. */
/* Before 5.11 a kernel buffer can be handed to ->unlocked_ioctl under set_fs(). */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
#define NM_IOC_FLAGS_VALUE 1
#endif

struct nm_fa_sample {
    bool known;
    int err[2];
#ifdef NM_HAVE_FILEATTR
    nm_fattr_t fa[2];
#endif
    /* The stock file's ->unlocked_ioctl: which of GETVERSION, GETFLAGS, FSGETXATTR it
     * answers ENOTTY, and its GETFLAGS value. */
    bool ioc_known;
    u8 ioc_enotty;
#ifdef NM_IOC_FLAGS_VALUE
    bool ioc_has_flags;
    int ioc_flags;
#endif
};

/* What a regular file mirrors from a stock regular file. Kept on a directory rule for its
 * children, which used to inherit the DIRECTORY's sample (no DIOALIGN, no THP mapping). */
struct nm_file_sample {
    bool known;
    u16 cap;
    u32 result_mask;
    u32 dio_mem, dio_off;
    u64 attributes, attr_mask;
    struct nm_fa_sample fa;
};

struct nm_inode_info {
    struct path r_path;
    struct path s_path;
    struct nomount_dir_node *dir_node;
    char v_ctx[NM_CTX_MAX];
    u16 v_ctx_len;
    unsigned long v_ino;
    u64 v_dino, v_pdino;
    dev_t v_dev, v_mapdev;
    struct timespec64 v_atime, v_mtime, v_ctime;
    struct timespec64 v_btime;
    u64 v_attributes, v_attr_mask;
    u32 v_blksize;
    u16 v_cratio;
    u32 v_result_mask;
    u32 v_dio_mem, v_dio_off;
    u16 v_cap;
    struct nm_fa_sample v_fa;
    struct nm_file_sample v_cfile;
    struct nm_scope_copy v_scope;
    kuid_t v_uid;
    kgid_t v_gid;
    umode_t v_mode;
    u16 flags;
    u32 gen;
    struct nm_dsnap *dsnap;
    spinlock_t dsnap_lock;
    u32 v_fh_state;             /* 2: v_fh holds the overlay handle template */
    u8 v_fh_len, v_fh_type;
    u8 v_fh[40];
    struct rcu_head rcu;
};

#define nm_get_real_inode(v_inode) \
    (((v_inode)->i_private && ((struct nm_inode_info *)(v_inode)->i_private)->r_path.dentry) ? \
        d_backing_inode(((struct nm_inode_info *)(v_inode)->i_private)->r_path.dentry) : NULL)

#define NM_CHILD_HT_BITS 5

struct nomount_child_node {
    struct rcu_head rcu;
    struct hlist_node hnode;
    u32 name_hash;
    u64 fake_ino;
    int id;
    u8 d_type;
    u16 flags;
    u16 name_len;
    struct nomount_rule *rule;

    char name[]; 
};

struct nm_rlist;
struct nm_mlist;

/* What a served stat of a hijacked directory is told, for one caller class. */
struct nm_hsz {
    u32 seq;
    bool valid;
    bool esz;
    int nld;
    s32 szd;
    loff_t esize;
};

struct nomount_dir_node {
    struct idr children_idr;
    DECLARE_HASHTABLE(children_ht, NM_CHILD_HT_BITS);
    /* The size stat last gave for this directory (erofs victims): what a SEEK_END lock
     * measures from in the out-of-tree module, which cannot hook fs/locks.c. */
    loff_t eof_seen;
    loff_t real_eof;
    loff_t max_real_pos;
    /* The stock directory's own position space, for a caller served s_path instead of
     * r_path: kept apart so neither moves the other's base. */
    loff_t stock_eof;
    loff_t max_stock_pos;
    /* Where the filesystem's own listing last ended, per space: a resumed pass legitimately
     * starts there even when it lies past the published base (ext4 htree ends at S64_MAX,
     * which no base can hold; f2fs and tmpfs ends grow). */
    loff_t real_end;
    loff_t stock_end;
    /* A hijacked erofs directory's real entries, read once (set-once, freed with the node). */
    struct nm_rlist *rlist;
    u64 bloom_mask[2];
    bool has_public;
    /* [hide-listed caller]: reused while nm_tree_seq still reads hsz.seq (engine-oracles-12). */
    seqlock_t hsz_lock;
    struct nm_hsz hsz[2];
    struct nm_mlist *mlist[2];  /* same key; the pointers are swapped under hsz_lock */
    atomic_t refcount;
    struct rcu_head rcu;
    union {
        struct inode *dir_inode;
        struct nomount_rule *owner_rule;
        unsigned long _tag_ptr;
    };
};

/* Who a rule is served to. Flat fields rather than a bitmap because the two
 * modes mean different things: a legacy uid is an APPID (matched modulo
 * NM_PER_USER_RANGE, so it follows an app across users), while a range is RAW
 * uids and deliberately does not.
 */
struct nm_uid_scope {
    unsigned int uid;
    unsigned int uid_end;
    unsigned int deny[NM_DENY_MAX];
    unsigned int deny_n;
};

struct nomount_rule {
    struct hlist_node vpath_node;
    struct hlist_node victim_node;
    struct nomount_dir_node *parent_dir;
    struct nomount_dir_node *this_dir;
    struct path r_path;
    struct path s_path;
    unsigned long v_ino;
    u64 v_dino, v_pdino;
    dev_t v_dev;
    dev_t v_mapdev;
    struct timespec64 v_atime, v_mtime, v_ctime;
    struct timespec64 v_btime;
    u64 v_attributes, v_attr_mask;
    u32 v_blksize;
    u16 v_cratio;
    u32 v_result_mask;
    u32 v_dio_mem, v_dio_off;
    u16 v_cap;
    struct nm_fa_sample v_fa;
    struct nm_file_sample v_cfile;
    u8  pending;    /* minted, not yet stamped -- see nm_rule_visible() */
    kuid_t v_uid;
    kgid_t v_gid;
    umode_t v_mode;
    char v_ctx[NM_CTX_MAX];
    u16 v_ctx_len;
    u32 v_hash;
    u16 v_len;
    u16 flags;
    unsigned int target_uid;
    unsigned int uid_end;
    unsigned int deny_appid[NM_DENY_MAX];
    u8 deny_n;

    char paths[]; 
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static const struct file_operations nm_file_fops_mmap_prepare;
static const struct file_operations nm_file_fops_mmap_prepare_thp;
#endif
static const struct file_operations nm_file_fops;
static const struct file_operations nm_file_fops_thp;
static const struct file_operations nm_file_fops_nodio;
static const struct file_operations nm_file_fops_thp_nodio;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
static const struct file_operations nm_file_fops_mmap_prepare_nodio;
static const struct file_operations nm_file_fops_mmap_prepare_thp_nodio;
#endif
static const struct inode_operations nm_file_iops;
static const struct file_operations nm_dir_fops;
static const struct inode_operations nm_dir_iops;
static const struct dentry_operations nm_dops;

static int nomount_generate_virtual_topology(struct nomount_rule *target_rule);
static struct nomount_rule *nm_alloc_rule(const char *v_path, const char *r_path, u16 v_len, u16 r_len, u32 flags, const struct nm_uid_scope *scope);
static void nm_free_rule(struct nomount_rule *rule);
static void nm_detach_rule_locked(struct nomount_rule *rule, struct hlist_head *victims, bool prune);
struct nm_rule_info {
    u32 flags;
    struct path s_path;
    unsigned long v_ino;
    u64 v_dino, v_pdino;
    dev_t v_dev, v_mapdev;
    struct timespec64 v_atime, v_mtime, v_ctime;
    struct timespec64 v_btime;
    u64 v_attributes, v_attr_mask;
    u32 v_blksize;
    u16 v_cratio;
    u32 v_result_mask;
    u32 v_dio_mem, v_dio_off;
    u16 v_cap;
    struct nm_fa_sample v_fa;
    struct nm_file_sample v_cfile;
    struct nm_scope_copy v_scope;
    kuid_t v_uid;
    kgid_t v_gid;
    umode_t v_mode;
    char v_ctx[NM_CTX_MAX];
    u16 v_ctx_len;
    struct path r_path;
    struct nomount_dir_node *this_dir;
    const void *dir_id;         /* this_dir for comparing only, still set after the put */
    u32 gen;
};

static struct inode *nomount_create_new_inode(struct super_block *virtual_sb, struct nm_rule_info *rule_info);
void vfs_map_meta_override(const struct inode *inode, dev_t *dev,
				 unsigned long *ino);

#define NM_POS_HEADROOM 65536

static inline bool nm_is_virtual_pos(const struct nomount_dir_node *d, loff_t pos)
{
    loff_t eof, mx;

    if (!d) return false;
    eof = READ_ONCE(d->real_eof);
    mx  = READ_ONCE(d->max_real_pos);
    return eof && pos > eof && pos > mx && pos <= eof + NM_POS_HEADROOM;
}

static inline void nm_note_real_pos(struct nomount_dir_node *d, loff_t pos)
{
    if (!d || pos <= 0 || pos > (loff_t)(S64_MAX - NM_POS_HEADROOM)) return;
    if (pos > READ_ONCE(d->max_real_pos)) WRITE_ONCE(d->max_real_pos, pos);
}

static inline bool nm_is_stock_virtual_pos(const struct nomount_dir_node *d, loff_t pos)
{
    loff_t eof, mx;

    if (!d) return false;
    eof = READ_ONCE(d->stock_eof);
    mx  = READ_ONCE(d->max_stock_pos);
    return eof && pos > eof && pos > mx && pos <= eof + NM_POS_HEADROOM;
}

static inline void nm_note_stock_pos(struct nomount_dir_node *d, loff_t pos)
{
    if (!d || pos <= 0 || pos > (loff_t)(S64_MAX - NM_POS_HEADROOM)) return;
    if (pos > READ_ONCE(d->max_stock_pos)) WRITE_ONCE(d->max_stock_pos, pos);
}

/* Monotonic, like nm_publish_real_eof(); the stock directory is read-only, so its end
 * does not move once seen. */
static inline void nm_publish_stock_eof(struct nomount_dir_node *d, loff_t eof_hint)
{
    loff_t base;

    if (!d) return;
    base = READ_ONCE(d->max_stock_pos);
    if (eof_hint > 0 && eof_hint <= (loff_t)(S64_MAX - NM_POS_HEADROOM) && eof_hint > base)
        base = eof_hint;
    if (!base) base = 2;
    if (base < READ_ONCE(d->stock_eof))
        return;
    WRITE_ONCE(d->stock_eof, base);
}

static inline void nm_publish_real_eof(struct nomount_dir_node *d, loff_t eof_hint)
{
    loff_t base;

    if (!d) return;
    base = READ_ONCE(d->max_real_pos);
    if (eof_hint > 0 && eof_hint <= (loff_t)(S64_MAX - NM_POS_HEADROOM) && eof_hint > base)
        base = eof_hint;
    if (!base) base = 2;
    /* MONOTONIC. It used to ignore whatever real_eof already held, so a publish could
     * move it DOWN -- and one dir_node is driven by two position spaces: a uid-blocked
     * caller is served info->s_path while everyone else gets info->r_path, and both
     * published here. Every virtual d_off is real_eof + gap + k, k the reader's own
     * ordinal in the tail (nm_emit_tail), decoded as pos - real_eof - gap, so a reader
     * part-way through the injected tail decoded against a base another reader had
     * moved: duplicate names if it grew, injected children
     * silently skipped if it shrank. Growing is harmless by comparison -- synthetic
     * offsets only have to sit above the real range and stay consistent -- so the max
     * now includes the current value. nm_dir_iterate_dir also no longer publishes at all
     * for a caller served s_path, which is the root cause; this makes it structural. */
    if (base < READ_ONCE(d->real_eof))
        return;
    WRITE_ONCE(d->real_eof, base);
}

#ifndef NOMOUNT_NL_PROTO
#define NOMOUNT_NL_PROTO 29
#endif

#define NM_CMD_TO_TYPE(c) (NLMSG_MIN_TYPE + (c))
#define NM_TYPE_TO_CMD(t) ((int)(t) - NLMSG_MIN_TYPE)

enum {
    NM_CMD_UNSPEC = 0,
    NM_CMD_GET_VERSION,
    NM_CMD_ADD_RULE,
    NM_CMD_DEL_RULE,
    NM_CMD_CLEAR_ALL,
    NM_CMD_ADD_UID,
    NM_CMD_DEL_UID,
    NM_CMD_GET_LIST,
    NM_CMD_GET_UIDS,
    NM_CMD_SET_KNOB,
    NM_CMD_GET_PATHHIDE,
    NM_CMD_GET_GHOST,
    __NM_CMD_MAX,
};

enum {
    NM_KNOB_RESERVED_0 = 0,
    NM_KNOB_RESERVED_1,
    NM_KNOB_RESERVED_2,
    NM_KNOB_RESERVED_3,
    NM_KNOB_VDIR_EROFS_SIZE,
    NM_KNOB_HIDE_ISOLATED,
    NM_KNOB_PATHHIDE,
    NM_KNOB_GHOST,
    __NM_KNOB_MAX,
};

enum {
    NOMOUNT_ATTR_UNSPEC = 0,
    NOMOUNT_ATTR_VIRTUAL_PATH,
    NOMOUNT_ATTR_REAL_PATH,
    NOMOUNT_ATTR_FLAGS,
    NOMOUNT_ATTR_UID,
    NOMOUNT_ATTR_VERSION,
    NOMOUNT_ATTR_PAYLOAD,
    NOMOUNT_ATTR_MODVER,
    /* Live knob state, so userspace can tell what the engine HOLDS from what a
     * config file asked for. A reply without it is an engine too old to answer,
     * which callers must grade as unmeasured rather than as agreement.
     *   bits 0-1  hide_isolated (0-3)
     *   bit  2    vdir_erofs_size
     */
    NOMOUNT_ATTR_KNOBS,
    /* Per-rule uid scoping. Both default to absent, which is the legacy shape:
     * uid_end 0 means NOMOUNT_ATTR_UID is an appid matched across every user,
     * and no DENY_APPIDS means no exclusion. DENY_APPIDS is a packed array of
     * at most NM_DENY_MAX u32 APPIDS (uid % NM_PER_USER_RANGE), sorted and
     * unique, so ONE rule hides from an app in every user -- work profile and
     * secondary users included. A raw-uid deny cannot express that: an appid is
     * 10397 under user 0 and 1010397 under user 10, which is not a range.
     * An engine that predates these ignores them (we parse liberally), so a
     * client MUST check NOMOUNT_ATTR_VERSION >= 36 before relying on them --
     * otherwise the scope is silently widened to whatever ATTR_UID alone meant,
     * which is the opposite of what the caller asked for.
     */
    NOMOUNT_ATTR_UID_END,
    NOMOUNT_ATTR_DENY_APPIDS,
    __NOMOUNT_ATTR_MAX,
};

static const struct nla_policy nomount_genl_policy[__NOMOUNT_ATTR_MAX];

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
    #define NM_NLMSG_PARSE(nlh, tb) \
        nlmsg_parse_deprecated((nlh), 0, (tb), __NOMOUNT_ATTR_MAX - 1, nomount_genl_policy, NULL)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
    #define NM_NLMSG_PARSE(nlh, tb) \
        nlmsg_parse((nlh), 0, (tb), __NOMOUNT_ATTR_MAX - 1, nomount_genl_policy, NULL)
#else
    #define NM_NLMSG_PARSE(nlh, tb) \
        nlmsg_parse((nlh), 0, (tb), __NOMOUNT_ATTR_MAX - 1, nomount_genl_policy)
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    #define IDMAP_PATH(path) mnt_idmap((path).mnt),
    #define IDMAP_ARG struct mnt_idmap *idmap,
    #define IDMAP_CALL idmap,
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    #define IDMAP_PATH(path) mnt_user_ns((path).mnt),
    #define IDMAP_ARG struct user_namespace *mnt_userns,
    #define IDMAP_CALL mnt_userns,
#else
    #define IDMAP_PATH(path)
    #define IDMAP_ARG
    #define IDMAP_CALL
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    #define NM_ACTOR_RET bool
    #define NM_ACTOR_CONTINUE true
#else
    #define NM_ACTOR_RET int
    #define NM_ACTOR_CONTINUE 0
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
    #define FLAGS_ARG , int flags
    #define FLAGS_VAL , flags
#else
    #define FLAGS_ARG
    #define FLAGS_VAL
#endif

static inline void nm_sync_inode_times(struct inode *v_inode, struct inode *r_inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    v_inode->i_atime_sec = r_inode->i_atime_sec;
    v_inode->i_atime_nsec = r_inode->i_atime_nsec;
    v_inode->i_mtime_sec = r_inode->i_mtime_sec;
    v_inode->i_mtime_nsec = r_inode->i_mtime_nsec;
    v_inode->i_ctime_sec = r_inode->i_ctime_sec;
    v_inode->i_ctime_nsec = r_inode->i_ctime_nsec;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
    inode_set_atime_to_ts(v_inode, inode_get_atime(r_inode));
    inode_set_mtime_to_ts(v_inode, inode_get_mtime(r_inode));
    inode_set_ctime_to_ts(v_inode, inode_get_ctime(r_inode));
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
    v_inode->i_atime = r_inode->i_atime;
    v_inode->i_mtime = r_inode->i_mtime;
    inode_set_ctime_to_ts(v_inode, inode_get_ctime(r_inode));
#else
    v_inode->i_atime = r_inode->i_atime;
    v_inode->i_mtime = r_inode->i_mtime;
    v_inode->i_ctime = r_inode->i_ctime;
#endif
}

static inline struct timespec64 nm_inode_mtime(struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
    return inode_get_mtime(inode);
#else
    return inode->i_mtime;
#endif
}

static inline int nm_call_iterate(struct file *file, struct dir_context *ctx, const struct file_operations *fop)
{
    if (fop->iterate_shared)
        return fop->iterate_shared(file, ctx);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
    else if (fop->iterate)
        return fop->iterate(file, ctx);
#endif
    return -ENOTDIR;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
#define nm_get_fop(p) ({                                                        \
    const struct file_operations *__nf = (p);                                   \
    struct nm_fop *__nr = __get_nm(__nf, struct nm_fop, fake_fop,               \
                                   iterate_shared, nomount_hijacked_iterate_dir);\
    if (!__nr)                                                                  \
        __nr = __get_nm(__nf, struct nm_fop, fake_fop,                          \
                        iterate, nomount_hijacked_iterate_dir);                 \
    __nr; })
#else
#define nm_get_fop(p) \
    __get_nm((p), struct nm_fop, fake_fop, iterate_shared, nomount_hijacked_iterate_dir)
#endif

static inline void nm_install_dentry_ops(struct dentry *dentry)
{
    dentry->d_flags &= ~(DCACHE_OP_HASH | DCACHE_OP_COMPARE |
                         DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE |
                         DCACHE_OP_DELETE | DCACHE_OP_PRUNE | DCACHE_OP_REAL);
    dentry->d_op = &nm_dops;
    dentry->d_flags |= DCACHE_OP_REVALIDATE;
}

/* Tags the real dentry a lookup hands a caller a scoped or hidden rule leaves on
 * the stock file. Before the filesystem's lookup: nm_tag_passthrough_dentry().
 * After it, on whatever the lookup returned: nm_retag_passthrough_dentry().
 * Both live in nomount.c beside nm_dops.
 */
static void nm_tag_passthrough_dentry(struct dentry *dentry);
static void nm_retag_passthrough_dentry(struct dentry *dentry);
static void nm_keep_unserved(struct dentry *dentry, bool stock);

#endif
