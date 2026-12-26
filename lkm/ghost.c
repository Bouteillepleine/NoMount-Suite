// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/percpu.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/stringhash.h>
#include <linux/string.h>
#include <linux/limits.h>
#include <linux/err.h>
#include <linux/types.h>
#include <linux/compiler.h>
#include "ghost.h"

/* The engine's uid classes, not a copy of them: a copy that drifts conceals from a
 * different set of uids than the engine blocks. */
#define NM_UIDCLASS_ONLY
#include "nomount.h"
#undef NM_UIDCLASS_ONLY

/* The engine owns the block list; this file keeps a replica of it, and a replica
 * that drifts is a leak rather than a stale cache. nomount hides from the two
 * isolated-process pools as well as from the appids on the list, and this table
 * never carried them -- so an isolated child of a hidden app was answered by
 * the engine's hijacked ops but NOT by the guards here, which re-opened every
 * oracle this file exists to close (measured on OP15 6.12.58: open(O_PATH)
 * returned the injected path and getxattr returned its label, as uid 90000,
 * 99000 and 99500).
 *
 * So ask the engine when it is linked in. Weak, so a tree built without nomount
 * still links and falls back to the table below -- the same arrangement the
 * engine already uses in the other direction for ghost_ctl().
 */
#ifdef MODULE
/* Out of tree the engine is in this same module, so the symbol is always
 * there and the weak form only costs: clang cannot reach a possibly-zero
 * address with adrp+add, so it emits R_AARCH64_ADR_GOT_PAGE, which
 * arch/arm64/kernel/module.c does not apply - the .ko links and insmod then
 * fails with "unsupported RELA relocation". Taking the address once keeps
 * the "is it linked" tests below reading a pointer rather than a constant,
 * and a pointer initialiser is a plain ABS64 the loader does apply. */
extern bool nm_uid_blocked(uid_t uid);
static bool (* const nm_uid_blocked_ptr)(uid_t uid) = nm_uid_blocked;
#define nm_uid_blocked nm_uid_blocked_ptr
#else
extern bool nm_uid_blocked(uid_t uid) __attribute__((weak));
#endif

#define GH_RULE_LEN	192
#define GH_MAX_UIDS	128
#define GH_MAX_RULES	65536
#define GH_HASH_BITS	13
#define GH_HASH_SIZE	(1u << GH_HASH_BITS)

struct gh_rule {
	struct hlist_node hnode;
	struct list_head lnode;
	struct rcu_head rcu;
	u32 hash;
	u16 len;
	bool prefix;
	char path[];
};

static struct hlist_head ghost_ht[GH_HASH_SIZE];
static HLIST_HEAD(ghost_prefixes);
static LIST_HEAD(ghost_all);
static int ghost_nrules;
static u32 ghost_uids[GH_MAX_UIDS];
static int ghost_nuids;
static u32 ghost_cuids[GH_MAX_UIDS];
static int ghost_ncuids;

static DEFINE_MUTEX(ghost_mutex);
static void ghost_clear_paths_locked(void);

#ifdef MODULE
/* A module's static per-cpu data comes out of the reserve every module shares
 * (PERCPU_MODULE_RESERVE, 8 KiB), and the vendor modules of an OPlus 6.1 phone
 * leave less than this buffer and pathhide's together: init_module answered
 * ENOMEM, "Could not allocate 8192 bytes percpu data". Allocated, it comes from
 * the dynamic area instead. nomount_lkm.c allocates it before any guard arms.
 */
static char (__percpu *ghost_pathbuf)[PATH_MAX];
#define GHOST_PATHBUF ghost_pathbuf

int ghost_pathbuf_init(void)
{
	ghost_pathbuf = alloc_percpu(char [PATH_MAX]);
	return ghost_pathbuf ? 0 : -ENOMEM;
}

/* Also drops the rules: nothing else frees them on unload. */
void ghost_pathbuf_exit(void)
{
	mutex_lock(&ghost_mutex);
	ghost_clear_paths_locked();
	mutex_unlock(&ghost_mutex);
	free_percpu(ghost_pathbuf);
	ghost_pathbuf = NULL;
}
#else
static DEFINE_PER_CPU(char [PATH_MAX], ghost_pathbuf);
#define GHOST_PATHBUF (&ghost_pathbuf)
#endif

static u32 ghost_appid(u32 uid)
{
	return nm_appid_of(uid);
}

/* Table membership alone. The add path dedupes with this and not with
 * ghost_uid_hidden(), which also answers true for the isolated pools: dedupe
 * against that would make adding a pool uid a silent no-op.
 */
static bool ghost_uid_in_table(u32 uid)
{
	int i, n = smp_load_acquire(&ghost_nuids);
	u32 appid = ghost_appid(uid);

	if (n > GH_MAX_UIDS)
		n = GH_MAX_UIDS;
	for (i = 0; i < n; i++) {
		u32 e = READ_ONCE(ghost_uids[i]);

		if (e == uid || e == appid)
			return true;
	}
	return false;
}

/* The uids userspace asked us to conceal from the callers in ghost_uids[].
 * Separate from that table on purpose: one says "this caller must not see",
 * the other says "this is what it must not see". A single list cannot express
 * the pair, and folding them would conceal the detectors from each other.
 */
bool ghost_uid_concealed(u32 uid)
{
	int i, n = smp_load_acquire(&ghost_ncuids);
	u32 appid = ghost_appid(uid);
	bool hit = false;

	/* Same clamp as ghost_uid_in_table(). The count is only ever raised under
	 * ghost_mutex behind a bound check, so this cannot fire -- it is here so
	 * that a torn or future-miscounted read walks the array and not past it.
	 */
	if (n > GH_MAX_UIDS)
		n = GH_MAX_UIDS;
	/* No early return: a uid's slot in the table must not show in the time. */
	for (i = 0; i < n; i++) {
		u32 e = READ_ONCE(ghost_cuids[i]);

		hit |= (e == uid) | (e == appid);
	}
	return hit;
}

static bool ghost_uid_hidden(u32 uid)
{
	/* The engine's answer is the definition of this predicate. Prefer it,
	 * never OR with it: a uid this table holds that the engine does NOT
	 * block would be answered -ENOENT by the guards while the engine served
	 * it real content -- one process, two views, which is a louder tell
	 * than the oracle being closed.
	 */
	if (nm_uid_blocked)
		return nm_uid_blocked(uid);

	/* No engine in this tree. Answer what it would have, including the two
	 * pools. This arm cannot read nm_hide_isolated, so it assumes that
	 * knob's default of both; on `nomount uid isolated none` it over-hides
	 * from isolated processes. That is the one case this fallback gets
	 * wrong, and it needs an engine too old to export the symbol above.
	 */
	if (nm_uid_is_appzygote(uid))
		return true;	/* an app's own zygote children */
	if (nm_uid_is_isolated(uid))
		return true;	/* the platform isolated pool */

	return ghost_uid_in_table(uid);
}

/* The task-visibility gate: true only when the caller is one we hide from and
 * @uid is one we conceal. getpriority()/ioprio_get() answer -ESRCH for it, the
 * same answer the kernel gives for a user that genuinely owns no task, so the
 * concealed uid is indistinguishable from an idle one rather than special.
 */
/* For a caller already known to be hidden. */
bool ghost_uid_concealed_from(u32 uid, u32 caller)
{
	/* The caller's own app always owns a task, so concealing it is the tell. */
	bool concealed = ghost_uid_concealed(uid);
	bool other = ghost_appid(uid) != ghost_appid(caller);

	return concealed & other;
}

bool ghost_uid_task_hidden(u32 uid)
{
	u32 caller;

	if (!READ_ONCE(ghost_ncuids))
		return false;
	caller = from_kuid(&init_user_ns, current_uid());
	return ghost_uid_concealed_from(uid, caller) && ghost_uid_hidden(caller);
}

static struct hlist_head *ghost_bucket(u32 hash)
{
	return &ghost_ht[hash & (GH_HASH_SIZE - 1)];
}

static bool ghost_path_rcu(const char *path, size_t plen)
{
	struct gh_rule *r;
	u32 hash;

	if (plen < GH_RULE_LEN) {
		hash = full_name_hash(NULL, path, plen);
		hlist_for_each_entry_rcu(r, ghost_bucket(hash), hnode) {
			if (r->hash == hash && r->len == plen &&
			    !memcmp(r->path, path, plen))
				return true;
		}
	}

	hlist_for_each_entry_rcu(r, &ghost_prefixes, hnode) {
		if (plen > r->len && !memcmp(path, r->path, r->len))
			return true;
	}
	return false;
}

/* Unicode default-ignorable code points.
 *
 * Measured on OP15: a caller refused /sdcard/Android/data with EACCES retried
 * the same component with one of these appended, and THAT open succeeded -
 * Android's own check compares the name, the filesystem resolves it anyway. The
 * character sits at the component boundary, so every spelling is a fresh string
 * and no rule text can enumerate them. Refusing the class is what closes it:
 * nothing on a real device needs a zero-width joiner in a path, so for a caller
 * we already hide from, such a path is answered the way a missing one is.
 *
 * This used to be eight UTF-8 strings matched with strstr(), which is a list and
 * not a class: the eight were the ones the detector had been seen using, and
 * U+FE0F or a tag character walked straight past them. The ranges below are
 * Default_Ignorable_Code_Point from DerivedCoreProperties in full, so there is
 * nothing left in the class to move to. The original eight - U+00AD, U+034F,
 * U+180E, U+200B, U+200C, U+200D, U+2060, U+FEFF - are all still covered.
 *
 * U+2066..U+2069 are included although they are NOT in the class. They are the
 * bidi isolates, they render as nothing, and they serve this bypass exactly as
 * the ignorables do; leaving them out on a technicality would be leaving the
 * door open on purpose.
 *
 * Deliberately NOT "refuse every non-ASCII byte". That would close the class and
 * then some: an app whose own files are named in Arabic or Thai would stop being
 * able to reach them, which is a visible break traded for nothing - these are
 * code points with no glyph, and there is no legitimate path that needs one.
 */
static const struct { u32 lo, hi; } ghost_ignorable[] = {
	{ 0x00AD,  0x00AD  },	/* SOFT HYPHEN */
	{ 0x034F,  0x034F  },	/* COMBINING GRAPHEME JOINER */
	{ 0x061C,  0x061C  },	/* ARABIC LETTER MARK */
	{ 0x115F,  0x1160  },	/* HANGUL CHOSEONG/JUNGSEONG FILLER */
	{ 0x17B4,  0x17B5  },	/* KHMER VOWEL INHERENT AQ, AA */
	{ 0x180B,  0x180F  },	/* MONGOLIAN FVS1-4 and VOWEL SEPARATOR */
	{ 0x200B,  0x200F  },	/* ZWSP, ZWNJ, ZWJ, LRM, RLM */
	{ 0x202A,  0x202E  },	/* LRE, RLE, PDF, LRO, RLO */
	{ 0x2060,  0x2064  },	/* WORD JOINER .. INVISIBLE PLUS */
	{ 0x2065,  0x2065  },	/* reserved */
	{ 0x2066,  0x2069  },	/* LRI, RLI, FSI, PDI - not in the class; see above */
	{ 0x206A,  0x206F  },	/* deprecated format controls */
	{ 0x3164,  0x3164  },	/* HANGUL FILLER */
	{ 0xFE00,  0xFE0F  },	/* VARIATION SELECTOR-1 .. 16 */
	{ 0xFEFF,  0xFEFF  },	/* ZERO WIDTH NO-BREAK SPACE */
	{ 0xFFA0,  0xFFA0  },	/* HALFWIDTH HANGUL FILLER */
	{ 0xFFF0,  0xFFF8  },	/* reserved */
	{ 0x1BCA0, 0x1BCA3 },	/* SHORTHAND FORMAT CONTROLS */
	{ 0x1D173, 0x1D17A },	/* MUSICAL SYMBOL BEGIN/END BEAM .. PHRASE */
	{ 0xE0000, 0xE0FFF },	/* TAGS, VARIATION SELECTORS SUPPLEMENT, reserved */
};

/* One code point, or 0 for a byte that cannot start a valid sequence. Always
 * advances, so the scan terminates on malformed input; a truncated sequence
 * stops at the NUL because that byte fails the continuation test, so this never
 * reads past the terminator.
 */
static u32 ghost_utf8_next(const char **pp)
{
	const unsigned char *b = (const unsigned char *)*pp;
	u32 c = b[0];
	int need, i;

	if (c < 0x80) {
		*pp = (const char *)(b + 1);
		return c;
	} else if ((c & 0xE0) == 0xC0) {
		need = 1; c &= 0x1F;
	} else if ((c & 0xF0) == 0xE0) {
		need = 2; c &= 0x0F;
	} else if ((c & 0xF8) == 0xF0) {
		need = 3; c &= 0x07;
	} else {
		*pp = (const char *)(b + 1);
		return 0;
	}

	for (i = 1; i <= need; i++) {
		if ((b[i] & 0xC0) != 0x80) {
			*pp = (const char *)(b + 1);
			return 0;
		}
		c = (c << 6) | (b[i] & 0x3F);
	}
	*pp = (const char *)(b + need + 1);
	return c;
}

/* Every ignorable is above U+007F, and a real path is nearly all ASCII, so the
 * early return is the branch that runs. */
static bool ghost_cp_ignorable(u32 c)
{
	int i;

	if (c < 0x80)
		return false;
	for (i = 0; i < (int)ARRAY_SIZE(ghost_ignorable); i++) {
		if (c < ghost_ignorable[i].lo)
			break;	/* table is sorted; no later range can match */
		if (c <= ghost_ignorable[i].hi)
			return true;
	}
	return false;
}

bool ghost_name_ignorable(const char *p)
{
	if (!p)
		return false;

	while (*p) {
		if (ghost_cp_ignorable(ghost_utf8_next(&p)))
			return true;
	}
	return false;
}

/* Drop every ignorable code point, IN PLACE, and return the new length.
 *
 * In place is safe and is why there is no second buffer: stripping only ever
 * shortens, so the write pointer never passes the read pointer. memmove, not
 * memcpy, because the two do overlap. @p must be writable -- ghost_hidden_path()
 * owns the per-CPU buffer d_path() rendered into, and ghost_hidden_name() copies
 * its const input in first.
 *
 * This is what makes the class check rule-ANCHORED. It used to be a standalone
 * verdict, so for a hide-listed uid EVERY path on the device carrying one of
 * these code points read as -ENOENT, rule or no rule: a chat download named
 * IMG<U+FE0F>.jpg could not be stat'ed or opened by the app that owns it while
 * getdents64 still listed it, and open(O_CREAT) answered ENOENT in a directory
 * the caller had just written to -- which cannot happen on a stock kernel, so
 * one pair of syscalls inside the app's own sandbox proved an interposer. The
 * bypass this was written for only exists where the filesystem folds names
 * (the emulated-storage tree); on /data/data there is nothing to alias, so the
 * refusal there was pure collateral. Testing the STRIPPED form against the rule
 * table still closes the /sdcard/Android/data<U+200B> spelling, because that one
 * strips to a path a rule names.
 */
static size_t ghost_strip_ignorable(char *p)
{
	const char *src = p;
	char *dst = p;

	while (*src) {
		const char *start = src;
		size_t n;

		if (ghost_cp_ignorable(ghost_utf8_next(&src)))
			continue;
		n = src - start;
		if (dst != start)
			memmove(dst, start, n);
		dst += n;
	}
	*dst = '\0';
	return dst - p;
}

bool ghost_hidden_path(const struct path *path)
{
	char (*bufp)[PATH_MAX];
	char *p;
	bool hit;
	u32 uid;

	/* No early return on an empty rule table. The class check below is now
	 * rule-anchored, so an empty table does mean "nothing to hide" here -- but
	 * ghost_path_rcu() already costs nothing with nrules == 0, and keeping the
	 * shape means the uid-table reasoning below stays the only gate that can
	 * make these guards dead code.
	 */
	/* An empty uid table means "no uid source" only when the engine is not
	 * the source. Keeping the old combined test here would make every guard
	 * dead code the moment userspace stops pushing a table it no longer
	 * needs to push.
	 */
	if (!nm_uid_blocked && !READ_ONCE(ghost_nuids))
		return false;
	if (!path || !path->dentry || !path->mnt)
		return false;

	uid = from_kuid(&init_user_ns, current_uid());
	if (!ghost_uid_hidden(uid))
		return false;

	hit = false;
	bufp = get_cpu_ptr(GHOST_PATHBUF);
	p = d_path(path, *bufp, PATH_MAX);
	if (!IS_ERR(p)) {
		size_t plen = strlen(p);

		/* The rule table on the path as rendered, first and always. */
		rcu_read_lock();
		hit = ghost_path_rcu(p, plen);
		rcu_read_unlock();

		/* Then, only if the path actually carries an ignorable code point,
		 * the same question about its stripped form: that is the aliased
		 * spelling a folding filesystem would resolve to the same file. The
		 * strip is in place in the buffer we own, which is why the original
		 * is tested first -- after this it is gone. */
		if (!hit && ghost_name_ignorable(p)) {
			size_t slen = ghost_strip_ignorable(p);

			if (slen) {
				rcu_read_lock();
				hit = ghost_path_rcu(p, slen);
				rcu_read_unlock();
			}
		}
	}
	put_cpu_ptr(GHOST_PATHBUF);

	return hit;
}

/* The same rule-anchored question about a path STRING the kernel has not resolved.
 *
 * do_filp_open() is the only guard openat() passes through -- the vfs_getattr and
 * user_path_at hooks never see it -- and at its entry the only thing that exists is
 * struct filename's unresolved name, so this takes a string rather than a struct path.
 *
 * ABSOLUTE ONLY, deliberately. A relative name cannot be matched against a table of
 * absolute rules, and guessing at the caller's cwd would be a second unmeasured claim,
 * so this answers false and leaves the open alone. The residual is
 * openat(AT_FDCWD, "a<U+200B>b") with a cwd inside a guarded tree, which is strictly
 * narrower than what it replaces: a class check that refused EVERY path carrying one of
 * these code points, for every hide-listed uid, anywhere on the device.
 *
 * No uid gate here. The caller holds one (nm_gp_open_entry tests nm_uid_blocked before
 * asking), and ghost_hidden_path() keeps its own because it is reached from hooks that
 * do not.
 */
/* "//" and "/./" name what "/" does. */
static bool ghost_name_unfolded(const char *name, size_t len)
{
	size_t i;

	for (i = 0; i + 1 < len; i++)
		if (name[i] == '/' && (name[i + 1] == '/' ||
		    (name[i + 1] == '.' && (i + 2 == len || name[i + 2] == '/'))))
			return true;
	return false;
}

static size_t ghost_fold(char *dst, const char *name, size_t len)
{
	size_t i = 0, o = 0, s;

	while (i < len) {
		while (i < len && name[i] == '/')
			i++;
		for (s = i; i < len && name[i] != '/'; i++)
			;
		if (i == s || (i - s == 1 && name[s] == '.'))
			continue;
		dst[o++] = '/';
		memcpy(dst + o, name + s, i - s);
		o += i - s;
	}
	if (!o)
		dst[o++] = '/';
	dst[o] = '\0';
	return o;
}

static bool ghost_hidden_len(const char *name, size_t len)
{
	char (*bufp)[PATH_MAX];
	bool hit = false, fold = ghost_name_unfolded(name, len);

	if (!fold) {
		rcu_read_lock();
		hit = ghost_path_rcu(name, len);
		rcu_read_unlock();
		if (hit || !ghost_name_ignorable(name))
			return hit;
	}

	/* @name is kernel memory we do not own, so the fold and the strip need a copy. */
	bufp = get_cpu_ptr(GHOST_PATHBUF);
	if (fold) {
		len = ghost_fold(*bufp, name, len);
		rcu_read_lock();
		hit = ghost_path_rcu(*bufp, len);
		rcu_read_unlock();
	} else {
		memcpy(*bufp, name, len);
		(*bufp)[len] = '\0';
	}
	if (!hit && ghost_name_ignorable(*bufp)) {
		len = ghost_strip_ignorable(*bufp);
		if (len) {
			rcu_read_lock();
			hit = ghost_path_rcu(*bufp, len);
			rcu_read_unlock();
		}
	}
	put_cpu_ptr(GHOST_PATHBUF);

	return hit;
}

/* The same question about the first @len bytes of @name. */
bool ghost_hidden_prefix(const char *name, size_t len)
{
	if (!name || name[0] != '/' || !len || len >= PATH_MAX)
		return false;
	if (!READ_ONCE(ghost_nrules))
		return false;
	return ghost_hidden_len(name, len);
}

bool ghost_hidden_name(const char *name)
{
	return name && ghost_hidden_prefix(name, strnlen(name, PATH_MAX));
}

/* The same question about the directory @name would be created in: an absent name's
 * O_CREAT answers ENOENT only when that directory is missing too. */
bool ghost_hidden_parent(const char *name)
{
	size_t len;

	if (!name || name[0] != '/')
		return false;
	len = strnlen(name, PATH_MAX);
	while (len > 1 && name[len - 1] == '/')
		len--;
	while (len && name[len - 1] != '/')
		len--;
	while (len > 1 && name[len - 1] == '/')
		len--;
	return len > 1 && ghost_hidden_prefix(name, len);
}

/* A module bind's SOURCE ROOT, matched in code rather than through the
 * hidden-path table.
 *
 * The table cannot carry this one. `nomount ghost sync` runs from service.sh on
 * every boot and REPROGRAMS the table from the Suite's injected-only rule
 * targets; a module bind root is never one of them, so an entry added by hand is
 * dropped on the next sync. Measured on an OP15: after `ghost sync` the entry
 * was gone and a hide-listed reader went straight back to seeing the line. A
 * table-only match is therefore inert from the first reboot onward, which is the
 * failure mode this guard exists to prevent.
 *
 * These two spellings are a fixed signature, not a tunable path -- a bind out of
 * the userdata f2fs renders as /adb/modules/... because that fs root maps to
 * /data, and /data/adb/modules/ covers layouts that render it in full. Neither
 * is ever a real lookup path, so matching them cannot over-hide. */
static bool ghost_mount_root_is_module(const char *p)
{
	return strncmp(p, "/adb/modules/", 13) == 0 ||
	       strncmp(p, "/data/adb/modules/", 18) == 0;
}

/* Same uid gate as ghost_hidden_path(), but matched against a mount's SOURCE
 * ROOT (mountinfo field 4) rather than its visible d_path: d_path renders the
 * mountpoint (/apex/.../dex2oat64), a path the binary still has to resolve, so
 * matching that would over-hide. Drops the one bind NoMount keeps by design from
 * an Android 17 zygote_next isolated reader, whose namespace is a copy of
 * init's and so still carries it. The hidden-path table is still consulted, so a
 * further root can be added at runtime without a kernel change -- but the guard
 * no longer DEPENDS on it, and deliberately does not return early on an empty
 * table. */
bool ghost_hidden_root(struct dentry *root)
{
	char (*bufp)[PATH_MAX];
	char *p;
	bool hit = false;
	u32 uid;

	if (!nm_uid_blocked && !READ_ONCE(ghost_nuids))
		return false;
	if (!root)
		return false;

	uid = from_kuid(&init_user_ns, current_uid());
	if (!ghost_uid_hidden(uid))
		return false;

	bufp = get_cpu_ptr(GHOST_PATHBUF);
	p = dentry_path_raw(root, *bufp, PATH_MAX);
	if (!IS_ERR(p)) {
		size_t plen = strlen(p);

		hit = ghost_mount_root_is_module(p);
		if (!hit && READ_ONCE(ghost_nrules)) {
			rcu_read_lock();
			hit = ghost_path_rcu(p, plen);
			rcu_read_unlock();
		}
	}
	put_cpu_ptr(GHOST_PATHBUF);

	return hit;
}

/* The same test, from the mount. */
bool ghost_hidden_mount(struct vfsmount *mnt)
{
	return mnt && ghost_hidden_root(mnt->mnt_root);
}

static int ghost_rule_sane(const char *s)
{
	size_t len = strlen(s);
	int slashes = 0;
	size_t i;

	if (len >= GH_RULE_LEN)
		return -ENAMETOOLONG;
	/* '@name' is an abstract socket, not a path: it has no slashes to count
	 * and no parent to walk. It shares this table so that one list covers
	 * both, and only ghost_abstract_hidden() ever looks it up.
	 */
	if (s[0] == '@')
		return len >= 2 ? 0 : -EINVAL;
	if (len < 6)
		return -EINVAL;
	if (s[0] != '/')
		return -EINVAL;
	for (i = 0; i < len; i++) {
		if (s[i] != '/')
			continue;
		slashes++;
		if (i + 1 < len && s[i + 1] == '/')
			return -EINVAL;
	}
	if (s[len - 1] == '/')
		return slashes >= 3 ? 0 : -EINVAL;
	return slashes >= 2 ? 0 : -EINVAL;
}

static struct gh_rule *ghost_find_locked(const char *s, size_t slen)
{
	struct gh_rule *r;
	u32 hash;

	if (slen && s[slen - 1] == '/') {
		hlist_for_each_entry(r, &ghost_prefixes, hnode)
			if (r->len == slen && !memcmp(r->path, s, slen))
				return r;
		return NULL;
	}
	hash = full_name_hash(NULL, s, slen);
	hlist_for_each_entry(r, ghost_bucket(hash), hnode)
		if (r->hash == hash && r->len == slen && !memcmp(r->path, s, slen))
			return r;
	return NULL;
}

static void ghost_drop_locked(struct gh_rule *r)
{
	hlist_del_rcu(&r->hnode);
	list_del(&r->lnode);
	WRITE_ONCE(ghost_nrules, ghost_nrules - 1);
	kfree_rcu(r, rcu);
}

/* Allocate and fill a rule without linking it. Split out of
 * ghost_add_path_locked() so a REPLACE can build its whole new set before it destroys
 * the old one -- see the staged pass in ghost_ctl(). */
static struct gh_rule *gh_rule_new(const char *s, size_t slen)
{
	struct gh_rule *r = kzalloc(sizeof(*r) + slen + 1, GFP_KERNEL);

	if (!r)
		return NULL;
	memcpy(r->path, s, slen);
	r->path[slen] = '\0';
	r->len = (u16)slen;
	r->prefix = s[slen - 1] == '/';
	r->hash = full_name_hash(NULL, s, slen);
	return r;
}

/* Link a rule readers can already be walking past. Not sleeping, so a replace that
 * stages first leaves no allocation inside its window. */
static void gh_rule_link_locked(struct gh_rule *r)
{
	list_add_tail(&r->lnode, &ghost_all);
	if (r->prefix)
		hlist_add_head_rcu(&r->hnode, &ghost_prefixes);
	else
		hlist_add_head_rcu(&r->hnode, ghost_bucket(r->hash));
	WRITE_ONCE(ghost_nrules, ghost_nrules + 1);
}

static int ghost_add_path_locked(const char *s, size_t slen)
{
	struct gh_rule *r;

	if (ghost_find_locked(s, slen))
		return 0;
	if (ghost_nrules >= GH_MAX_RULES)
		return -ENOSPC;
	r = gh_rule_new(s, slen);
	if (!r)
		return -ENOMEM;
	gh_rule_link_locked(r);
	return 0;
}

static int ghost_del_path_locked(const char *s)
{
	struct gh_rule *r = ghost_find_locked(s, strlen(s));

	if (!r)
		return -ENOENT;
	ghost_drop_locked(r);
	return 0;
}

static void ghost_clear_paths_locked(void)
{
	struct gh_rule *r, *tmp;

	list_for_each_entry_safe(r, tmp, &ghost_all, lnode)
		ghost_drop_locked(r);
	WRITE_ONCE(ghost_nrules, 0);
}

static int ghost_add_cuid_locked(u32 uid)
{
	if (ghost_uid_concealed(uid))
		return 0;
	if (ghost_ncuids >= GH_MAX_UIDS)
		return -ENOSPC;
	WRITE_ONCE(ghost_cuids[ghost_ncuids], uid);
	smp_wmb();
	WRITE_ONCE(ghost_ncuids, ghost_ncuids + 1);
	return 0;
}

static int ghost_del_cuid_locked(u32 uid)
{
	int i, n = ghost_ncuids;

	for (i = 0; i < n; i++) {
		if (ghost_cuids[i] == uid) {
			WRITE_ONCE(ghost_cuids[i], ghost_cuids[n - 1]);
			smp_wmb();
			WRITE_ONCE(ghost_ncuids, n - 1);
			return 0;
		}
	}
	return -ENOENT;
}

static int ghost_add_uid_locked(u32 uid)
{
	if (ghost_uid_in_table(uid))
		return 0;
	if (ghost_nuids >= GH_MAX_UIDS)
		return -ENOSPC;
	WRITE_ONCE(ghost_uids[ghost_nuids], uid);
	smp_wmb();
	WRITE_ONCE(ghost_nuids, ghost_nuids + 1);
	return 0;
}

static int ghost_del_uid_locked(u32 uid)
{
	int i, n = ghost_nuids;

	for (i = 0; i < n; i++) {
		if (ghost_uids[i] == uid) {
			WRITE_ONCE(ghost_uids[i], ghost_uids[n - 1]);
			smp_wmb();
			WRITE_ONCE(ghost_nuids, n - 1);
			return 0;
		}
	}
	return -ENOENT;
}

static int ghost_next_token(const char **pp, const char *end, char *out)
{
	const char *p = *pp, *s;
	size_t len;

	for (;;) {
		while (p < end && (*p == '\n' || *p == '\r'))
			p++;
		if (p >= end) {
			*pp = p;
			return 0;
		}
		s = p;
		while (p < end && *p != '\n' && *p != '\r')
			p++;
		len = p - s;
		if (!len)
			continue;
		*pp = p;
		if (len >= GH_RULE_LEN)
			return -ENAMETOOLONG;
		if (memchr(s, '\0', len))
			return -EINVAL;
		memcpy(out, s, len);
		out[len] = '\0';
		return len;
	}
}

/* Is @name an abstract socket this caller must not reach?
 *
 * Answering -ECONNREFUSED for it is what an app already gets when the listener
 * is not there, so a hidden socket is indistinguishable from an absent one
 * rather than special. Shares the path table via an '@' prefix.
 */
bool ghost_abstract_hidden(const char *name, int len)
{
	char buf[GH_RULE_LEN];
	bool hit;

	if (!READ_ONCE(ghost_nrules) || len <= 0 || len + 2 > GH_RULE_LEN)
		return false;
	if (!nm_uid_blocked && !READ_ONCE(ghost_nuids))
		return false;
	if (!ghost_uid_hidden(from_kuid(&init_user_ns, current_uid())))
		return false;

	buf[0] = '@';
	memcpy(buf + 1, name, len);
	rcu_read_lock();
	hit = ghost_path_rcu(buf, len + 1);
	rcu_read_unlock();
	return hit;
}

int ghost_ctl(const char *buf, size_t count)
{
	char line[GH_RULE_LEN];
	const char *p, *end = buf + count;
	int ret = 0, first_err = 0, len, ntok = 0;
	bool replace;
	char op, mode;
	u32 uid;

	if (count < 2)
		return -EINVAL;
	op = buf[0];
	mode = buf[1];
	if (op != 'p' && op != 'u' && op != 'c')
		return -EINVAL;

	if (mode == '-') {
		for (p = buf + 2; p < end; p++)
			if (*p != '\n' && *p != '\r')
				return -EINVAL;
		mutex_lock(&ghost_mutex);
		if (op == 'p')
			ghost_clear_paths_locked();
		else if (op == 'c')
			WRITE_ONCE(ghost_ncuids, 0);
		else
			WRITE_ONCE(ghost_nuids, 0);
		mutex_unlock(&ghost_mutex);
		return 0;
	}
	if (mode != '+' && mode != '~' && mode != '=')
		return -EINVAL;
	replace = (mode == '=');

	p = buf + 2;

	if (replace) {
		const char *scan = p;
		int nnew = 0;

		while ((len = ghost_next_token(&scan, end, line)) != 0) {
			if (len < 0)
				return len;
			if (op == 'p') {
				ret = ghost_rule_sane(line);
				if (ret)
					return ret;
			} else {
				if (kstrtou32(line, 10, &uid) || uid == 0)
					return -EINVAL;
			}
			nnew++;
		}
		/* An empty list is a refusal, not a clear: that is '-'. */
		if (!nnew)
			return -EINVAL;
		if (nnew > (op == 'p' ? GH_MAX_RULES : GH_MAX_UIDS))
			return -ENOSPC;
	}

	mutex_lock(&ghost_mutex);
	/* A path REPLACE stages the whole new set before it destroys the old one.
	 *
	 * It used to clear first and then re-add entry by entry with kzalloc(GFP_KERNEL).
	 * Readers never take ghost_mutex -- ghost_hidden_path() and
	 * ghost_abstract_hidden() walk the lists under RCU -- so for the length of that
	 * rebuild, every sleeping allocation included, they saw a table that was empty and
	 * then partial and answered "not hidden". The direction is OPEN, not stale: a
	 * hide-listed app polling access(), truncate() or the xattr entry points during
	 * `nomount ghost sync` got the real answer. And an -ENOMEM partway through left the
	 * table permanently short, with the error returned and the old set already gone.
	 *
	 * Staging removes every allocation from the window and makes failure harmless: on
	 * -ENOMEM nothing has been unlinked, so the live table is still the old one. What
	 * remains is the unlink-then-link sequence itself, which does not sleep. That is a
	 * much smaller window, not zero -- closing it entirely means making ghost_ht and
	 * ghost_prefixes a pointer swapped with rcu_assign_pointer(), which rewrites every
	 * reader's dereference, and this file has never executed on any device. */
	if (replace && op == 'p') {
		/* Every token here is already known good: the validation pass above returns
		 * on a malformed token or an insane rule, and bounds the count, all before
		 * the mutex. So this only has to allocate -- and the one failure left,
		 * -ENOMEM, now leaves the live table untouched instead of short. */
		LIST_HEAD(staged);
		struct gh_rule *r, *tmp;
		const char *sp = p;
		int nstaged = 0;

		while ((len = ghost_next_token(&sp, end, line)) != 0) {
			if (len < 0) {
				/* Unreachable: the validation pass returns on this. Recorded
				 * rather than skipped, so a future change that loosens that
				 * pass cannot make this truncate the set in silence. */
				first_err = len;
				break;
			}
			r = gh_rule_new(line, len);
			if (!r) {
				first_err = -ENOMEM;
				break;
			}
			list_add_tail(&r->lnode, &staged);
			nstaged++;
		}
		if (first_err || !nstaged) {
			list_for_each_entry_safe(r, tmp, &staged, lnode) {
				list_del(&r->lnode);
				kfree(r);
			}
			mutex_unlock(&ghost_mutex);
			/* !nstaged keeps the old answer for an empty payload: the token
			 * loop below would have run zero times and returned -EINVAL. */
			return first_err ? first_err : -EINVAL;
		}
		ghost_clear_paths_locked();
		list_for_each_entry_safe(r, tmp, &staged, lnode) {
			list_del(&r->lnode);
			if (ghost_find_locked(r->path, r->len))
				kfree(r);          /* duplicate within the set */
			else
				gh_rule_link_locked(r);
		}
		mutex_unlock(&ghost_mutex);
		return 0;
	}
	if (replace) {
		if (op == 'c')
			WRITE_ONCE(ghost_ncuids, 0);
		else
			WRITE_ONCE(ghost_nuids, 0);
	}
	while ((len = ghost_next_token(&p, end, line)) != 0) {
		if (len < 0) {
			if (!first_err)
				first_err = len;
			continue;
		}
		if (op == 'p') {
			ret = ghost_rule_sane(line);
			if (!ret) {
				if (mode == '~')
					ret = ghost_del_path_locked(line);
				else
					ret = ghost_add_path_locked(line, len);
			}
		} else {
			if (kstrtou32(line, 10, &uid) || uid == 0)
				ret = -EINVAL;
			else if (op == 'c')
				ret = (mode == '~') ? ghost_del_cuid_locked(uid)
						    : ghost_add_cuid_locked(uid);
			else if (mode == '~')
				ret = ghost_del_uid_locked(uid);
			else
				ret = ghost_add_uid_locked(uid);
		}
		if (ret && !first_err)
			first_err = ret;
		ntok++;
	}
	mutex_unlock(&ghost_mutex);

	if (!first_err && !ntok)
		return -EINVAL;
	return first_err;
}

int ghost_get_rule(int idx, char *out, size_t outsz)
{
	struct gh_rule *r;
	int len = 0, i = 0;

	if (!out || outsz < GH_RULE_LEN + 4 || idx < 0)
		return -EINVAL;

	mutex_lock(&ghost_mutex);
	if (idx < ghost_nrules) {
		list_for_each_entry(r, &ghost_all, lnode) {
			if (i++ != idx)
				continue;
			len = scnprintf(out, outsz, "p %s", r->path);
			break;
		}
	} else {
		idx -= ghost_nrules;
		if (idx < ghost_nuids)
			len = scnprintf(out, outsz, "u %u", ghost_uids[idx]);
		else if (idx - ghost_nuids < ghost_ncuids)
			len = scnprintf(out, outsz, "c %u",
					ghost_cuids[idx - ghost_nuids]);
	}
	mutex_unlock(&ghost_mutex);
	return len;
}
