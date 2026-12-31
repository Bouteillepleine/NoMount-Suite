/* PID 1 of the qemu engine smoke boot (tests/qemu/smoke.py builds the initramfs around it).
 *
 * Drives the engine with the repo's own nm client and prints one "NMSMOKE <verdict> <check>"
 * line per check on the serial port; smoke.py decides pass or fail from those lines and the
 * kernel log around them. nmsmoke.mode=lkm loads /nomount.ko with /bin/loader (ko-loader)
 * first, on a stock kernel. nmsmoke.xfail=a,b names known issues: those report XFAIL while
 * they fail and XPASS once they pass, which smoke.py treats as a failure until the name is
 * dropped from the list.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <linux/loop.h>
#include <linux/netlink.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <linux/securebits.h>
#include <sys/inotify.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define HIDDEN_UID 10123
#define CONCEALED_UID 10777
#define IDLE_UID 10778 /* no task ever runs as it */
#define OTHER_UID 10555 /* an app nothing conceals */

static char mode[32] = "builtin";
static char xfails[256];
static char maps_rw[32];
static char bl_mode[8];
static int bl_hidden;
static int n_pass, n_fail, n_xfail, n_xpass;

static void say(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(buf) - 2)
		n = sizeof(buf) - 2;
	buf[n++] = '\n';
	if (write(1, buf, n) < 0) {
		/* nowhere left to report to */
	}
}

static int listed(const char *list, const char *name)
{
	size_t len = strlen(name);
	const char *p = list;

	while (*p) {
		const char *e = strchr(p, ',');
		size_t l = e ? (size_t)(e - p) : strlen(p);

		if (l == len && !strncmp(p, name, len))
			return 1;
		if (!e)
			break;
		p = e + 1;
	}
	return 0;
}

static void check(const char *name, int ok, const char *fmt, ...)
{
	char detail[512] = "";
	va_list ap;
	int xf = listed(xfails, name);

	va_start(ap, fmt);
	vsnprintf(detail, sizeof(detail), fmt, ap);
	va_end(ap);
	if (ok && !xf) {
		n_pass++;
		say("NMSMOKE PASS %s", name);
	} else if (ok) {
		n_xpass++;
		say("NMSMOKE XPASS %s: a known issue now passes - drop it from the xfail list", name);
	} else if (xf) {
		n_xfail++;
		say("NMSMOKE XFAIL %s: %s", name, detail);
	} else {
		n_fail++;
		say("NMSMOKE FAIL %s: %s", name, detail);
	}
}

/* Runs argv with stdout+stderr captured into out; returns the exit status, or -1. */
static int run(char *const argv[], char *out, size_t outsz)
{
	int p[2], st;
	size_t got = 0;
	pid_t pid;

	if (pipe(p))
		return -1;
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		dup2(p[1], 1);
		dup2(p[1], 2);
		close(p[0]);
		close(p[1]);
		execv(argv[0], argv);
		_exit(127);
	}
	close(p[1]);
	for (;;) {
		ssize_t r = read(p[0], out + got, outsz - 1 - got);

		if (r <= 0)
			break;
		got += r;
		if (got >= outsz - 1)
			break;
	}
	out[got] = 0;
	close(p[0]);
	if (waitpid(pid, &st, 0) < 0)
		return -1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int nm(const char *a1, const char *a2, const char *a3)
{
	char *argv[] = { "/bin/nm", (char *)a1, (char *)a2, (char *)a3, NULL };
	char out[1024];
	int rc = run(argv, out, sizeof(out));

	if (rc != 0)
		say("NMSMOKE INFO nm %s %s %s -> rc %d: %s", a1, a2 ? a2 : "", a3 ? a3 : "", rc, out);
	return rc;
}

static long slurp(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	long got = 0;

	if (fd < 0)
		return -errno;
	for (;;) {
		ssize_t r = read(fd, buf + got, sz - 1 - got);

		if (r < 0) {
			got = -errno;
			break;
		}
		if (r == 0)
			break;
		got += r;
		if ((size_t)got >= sz - 1)
			break;
	}
	close(fd);
	if (got >= 0)
		buf[got] = 0;
	return got;
}

struct d64 {
	unsigned long long ino;
	long long off;
	unsigned short reclen;
	unsigned char type;
	char name[];
};

/* Entries other than . and .., and how many of them are named `name`. */
static int count_entries(const char *dir, const char *name, int *hits)
{
	char buf[8192];
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC), n = 0;

	*hits = 0;
	if (fd < 0)
		return -errno;
	for (;;) {
		long r = syscall(SYS_getdents64, fd, buf, sizeof(buf));
		long o;

		if (r < 0) {
			n = -errno;
			break;
		}
		if (r == 0)
			break;
		for (o = 0; o < r;) {
			struct d64 *d = (struct d64 *)(buf + o);

			if (strcmp(d->name, ".") && strcmp(d->name, "..")) {
				n++;
				if (!strcmp(d->name, name))
					(*hits)++;
			}
			o += d->reclen;
		}
	}
	close(fd);
	return n;
}

static int loop_attach(const char *img, const char *dev_out_fmt, char *dev, size_t devsz, int rw)
{
	int ctl, back, lfd, n;

	ctl = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return -errno;
	n = ioctl(ctl, LOOP_CTL_GET_FREE);
	close(ctl);
	if (n < 0)
		return -errno;
	snprintf(dev, devsz, dev_out_fmt, n);
	if (mknod(dev, S_IFBLK | 0600, makedev(7, n)) && errno != EEXIST)
		return -errno;
	back = open(img, (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
	if (back < 0)
		return -errno;
	lfd = open(dev, (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
	if (lfd < 0) {
		close(back);
		return -errno;
	}
	if (ioctl(lfd, LOOP_SET_FD, back)) {
		int e = errno;

		close(lfd);
		close(back);
		return -e;
	}
	close(back);
	close(lfd);
	return 0;
}

static int mount_victim(const char *img, const char *fstype, const char *at)
{
	char dev[64];
	int rc = loop_attach(img, "/dev/loop%d", dev, sizeof(dev), 0);

	if (rc) {
		say("NMSMOKE INFO loop for %s: %s", img, strerror(-rc));
		return rc;
	}
	if (mount(dev, at, fstype, MS_RDONLY, NULL)) {
		rc = -errno;
		say("NMSMOKE INFO mount %s on %s (%s): %s", dev, at, fstype, strerror(errno));
		return rc;
	}
	return 0;
}

static int copy_tree(const char *from, const char *to)
{
	DIR *d = opendir(from);
	struct dirent *e;
	int rc = 0;

	if (!d)
		return -errno;
	while (!rc && (e = readdir(d))) {
		char s[PATH_MAX], t[PATH_MAX], buf[4096];
		struct stat st;
		ssize_t n;
		int in, out;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		snprintf(s, sizeof(s), "%s/%s", from, e->d_name);
		snprintf(t, sizeof(t), "%s/%s", to, e->d_name);
		if (lstat(s, &st)) {
			rc = -errno;
		} else if (S_ISDIR(st.st_mode)) {
			rc = mkdir(t, st.st_mode & 07777) ? -errno : copy_tree(s, t);
		} else {
			in = open(s, O_RDONLY | O_CLOEXEC);
			out = open(t, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, st.st_mode & 07777);
			if (in < 0 || out < 0)
				rc = -errno;
			while (!rc && (n = read(in, buf, sizeof(buf))) > 0)
				if (write(out, buf, n) != n)
					rc = -EIO;
			if (in >= 0)
				close(in);
			if (out >= 0)
				close(out);
		}
	}
	closedir(d);
	return rc;
}

/* The module tree moves onto ext4, as /data/adb/modules is: before 6.0 setfl(O_DIRECT)
 * asks the served file's mapping, which is the module file's, and ramfs has no direct_IO. */
static int mount_module_tree(void)
{
	char dev[64];
	int rc = loop_attach("/module.ext4", "/dev/loop%d", dev, sizeof(dev), 1);

	if (!rc && mount(dev, "/mnt", "ext4", 0, NULL))
		rc = -errno;
	if (!rc)
		rc = copy_tree("/m", "/mnt");
	if (!rc && mount("/mnt", "/m", NULL, MS_MOVE, NULL))
		rc = -errno;
	if (rc)
		say("NMSMOKE INFO module tree on ext4: %s", strerror(-rc));
	return rc;
}

static void cmdline(void)
{
	char buf[2048], *t, *save = NULL;

	if (slurp("/proc/cmdline", buf, sizeof(buf)) <= 0)
		return;
	for (t = strtok_r(buf, " \n", &save); t; t = strtok_r(NULL, " \n", &save)) {
		if (!strncmp(t, "nmsmoke.mode=", 13))
			snprintf(mode, sizeof(mode), "%s", t + 13);
		else if (!strncmp(t, "nmsmoke.xfail=", 14))
			snprintf(xfails, sizeof(xfails), "%s", t + 14);
		else if (!strncmp(t, "nmsmoke.maps_rw=", 16))
			snprintf(maps_rw, sizeof(maps_rw), "%s", !strcmp(t + 16, "1") ? "maps_rw_vma=1" :
				 !strcmp(t + 16, "2") ? "maps_rw_map=1" : "");
		else if (!strncmp(t, "nmsmoke.bl=", 11))
			snprintf(bl_mode, sizeof(bl_mode), "%s", !strcmp(t + 11, "1") ? "bl=1" :
				 !strcmp(t + 11, "2") ? "bl=2" : "");
		else if (!strcmp(t, "nmsmoke.bl_hidden=1"))
			bl_hidden = 1;
	}
}

static int same(const char *a, long alen, const char *b)
{
	return alen == (long)strlen(b) && !memcmp(a, b, alen);
}

static const char *stock_hosts = "127.0.0.1 localhost\n::1 ip6-localhost\n";
static const char *module_hosts = "# NoMount smoke: served from the module\n127.0.0.1 localhost\n0.0.0.0 ads.example\n";
static const char *module_injected = "injected by the smoke module\n";

/* setfl(O_DIRECT), then a `len`-byte read at `at`: 1 for data, 0 for none, or -errno. */
static long dio_read(const char *p, off_t at, size_t len)
{
	void *b = NULL;
	long r;
	int fd = open(p, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1000 - errno;
	if (fcntl(fd, F_SETFL, O_DIRECT)) {
		r = -2000 - errno;
	} else if (posix_memalign(&b, 4096, 4096)) {
		r = -3000;
	} else {
		r = pread(fd, b, len, at);
		r = r < 0 ? -errno : r > 0;
	}
	free(b);
	close(fd);
	return r;
}

/* The served/injected checks for one victim mount: rules under /<root>/etc. */
#define SMOKE_IOC_GETFLAGS	_IOR('f', 1, long)
#define SMOKE_IOC32_GETFLAGS	_IOR('f', 1, int)

/* errno of a native GETFLAGS ioctl, 0 when it answered; -1000-errno if the open failed. */
static int getflags_errno(const char *p, unsigned long cmd)
{
	long v = 0;
	int fd = open(p, O_RDONLY | O_CLOEXEC), e;

	if (fd < 0)
		return -1000 - errno;
	e = ioctl(fd, cmd, &v) ? errno : 0;
	close(fd);
	return e;
}

/* The dev:ino `from` (maps or smaps) shows for the mapping that starts at `at`; 0 when found. */
static int maps_devino_in(const char *from, void *at, unsigned int *mjr, unsigned int *mnr,
			  unsigned long *ino)
{
	char line[512];
	FILE *f = fopen(from, "re");
	int rc = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		unsigned long lo;

		if (sscanf(line, "%lx-%*x %*s %*x %x:%x %lu", &lo, mjr, mnr, ino) == 4 &&
		    lo == (unsigned long)at) {
			rc = 0;
			break;
		}
	}
	fclose(f);
	return rc;
}

static int maps_devino(void *at, unsigned int *mjr, unsigned int *mnr, unsigned long *ino)
{
	return maps_devino_in("/proc/self/maps", at, mjr, mnr, ino);
}

/* Mapped, each path shows in maps the dev:ino stat gives it: the task_mmu.c hunk, or the
 * LKM's maps probes or line rewrite. Apps read their own maps, so a mismatch is a tell. */
static void maps_check(const char *name, const char *from, const char *const *paths, int n)
{
	char why[512] = "";
	size_t o = 0;
	int i, ok = 1;

	for (i = 0; i < n; i++) {
		unsigned int mjr = 0, mnr = 0;
		unsigned long ino = 0;
		void *at = MAP_FAILED;
		struct stat st;
		int fd = open(paths[i], O_RDONLY | O_CLOEXEC), e = 0;

		if (fd < 0 || stat(paths[i], &st))
			e = errno;
		else if ((at = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED)
			e = errno;
		if (e || maps_devino_in(from, at, &mjr, &mnr, &ino)) {
			ok = 0;
			o += snprintf(why + o, sizeof(why) - o, "%s: not mapped (errno %d); ", paths[i], e);
		} else {
			if (mjr != major(st.st_dev) || mnr != minor(st.st_dev) || ino != st.st_ino)
				ok = 0;
			o += snprintf(why + o, sizeof(why) - o, "%s maps %x:%x %lu, stat %x:%x %lu; ", paths[i],
				      mjr, mnr, ino, major(st.st_dev), minor(st.st_dev), (unsigned long)st.st_ino);
		}
		if (o >= sizeof(why))
			o = sizeof(why) - 1;
		if (at != MAP_FAILED)
			munmap(at, 4096);
		if (fd >= 0)
			close(fd);
	}
	check(name, ok, "%s", why);
}

/* An injected file in an overlayfs dir: before 6.8 maps shows a stock file's lower fs,
 * while the injected inode sits on the overlay's own superblock, so this is the case the
 * maps spoof has to change (the /product/overlay one). Its maps dev must be a stock
 * sibling's and its ino the one stat gives. From 6.8 maps shows the overlay for both. */
static void ovl_maps_check(void)
{
	unsigned int sm = 0, sn = 0, im = 0, in = 0, jm = 0, jn = 0, rel_a = 0, rel_b = 0;
	unsigned long sino = 0, iino = 0, jino = 0;
	void *sa = MAP_FAILED, *ia = MAP_FAILED;
	struct stat st, od;
	int sfd, ifd, rc, e = 0, live, pre68, smaps;
	char uts[64];
	long got = slurp("/proc/sys/kernel/osrelease", uts, sizeof(uts));

	pre68 = got > 0 && sscanf(uts, "%u.%u", &rel_a, &rel_b) == 2 &&
		(rel_a < 6 || (rel_a == 6 && rel_b < 8));
	if (mount("overlay", "/o", "overlay", MS_RDONLY, "lowerdir=/v/ovl:/v/ovl2")) {
		check("maps_devino_ovl", 0, "mount overlay on /o: %s", strerror(errno));
		return;
	}
	rc = nm("add", "/o/inj.bin", "/m/o/inj.bin");
	sfd = open("/o/stock.bin", O_RDONLY | O_CLOEXEC);
	ifd = open("/o/inj.bin", O_RDONLY | O_CLOEXEC);
	if (sfd >= 0)
		sa = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, sfd, 0);
	if (ifd >= 0)
		ia = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, ifd, 0);
	if (sfd < 0 || ifd < 0 || sa == MAP_FAILED || ia == MAP_FAILED || stat("/o/inj.bin", &st) ||
	    stat("/o", &od))
		e = errno;
	if (rc || e || maps_devino(sa, &sm, &sn, &sino) || maps_devino(ia, &im, &in, &iino) ||
	    maps_devino_in("/proc/self/smaps", ia, &jm, &jn, &jino)) {
		check("maps_devino_ovl", 0, "nm add rc %d, stock fd %d, injected fd %d, errno %d", rc, sfd,
		      ifd, e);
	} else {
		/* Before 6.8 the stock line must name another dev than the overlay's, or the
		 * spoof had nothing to change and a pass would prove nothing. */
		live = sm != major(od.st_dev) || sn != minor(od.st_dev);
		/* The rewrite forced on show_map() alone leaves smaps to the kernel. */
		smaps = !pre68 || strcmp(maps_rw, "maps_rw_map=1");
		check("maps_devino_ovl", im == sm && in == sn && iino == st.st_ino &&
		      (!smaps || (jm == im && jn == in && jino == iino)) && (live || !pre68),
		      "injected maps %x:%x %lu, smaps %x:%x %lu, stat ino %lu; stock sibling maps %x:%x %lu; overlay %x:%x%s",
		      im, in, iino, jm, jn, jino, (unsigned long)st.st_ino, sm, sn, sino, major(od.st_dev),
		      minor(od.st_dev), live ? "" : pre68 ? " (nothing to change: no proof)" : " (6.8+)");
	}
	if (sa != MAP_FAILED)
		munmap(sa, 4096);
	if (ia != MAP_FAILED)
		munmap(ia, 4096);
	if (sfd >= 0)
		close(sfd);
	if (ifd >= 0)
		close(ifd);
	nm("del", "/o/inj.bin", NULL);
	umount("/o");
}

static void victim_checks(const char *root, const char *fs, int stock_entries)
{
	char vh[128], vi[128], ve[128], mh[128], mi[128], vb[128], mb[128], name[64], buf[512];
	struct stat st;
	long got;
	int n, hits;

	snprintf(ve, sizeof(ve), "%s/etc", root);
	snprintf(vh, sizeof(vh), "%s/etc/hosts", root);
	snprintf(vi, sizeof(vi), "%s/etc/injected.conf", root);
	snprintf(mh, sizeof(mh), "/m%s/etc/hosts", root);
	snprintf(mi, sizeof(mi), "/m%s/etc/injected.conf", root);
	snprintf(vb, sizeof(vb), "%s/etc/sub/big.bin", root);
	snprintf(mb, sizeof(mb), "/m%s/etc/sub/big.bin", root);

	n = nm("add", vh, mh);
	n |= nm("add", vi, mi);
	n |= nm("add", vb, mb);
	snprintf(name, sizeof(name), "rules_added_%s", fs);
	check(name, n == 0, "nm add returned non-zero");

	got = slurp(vh, buf, sizeof(buf));
	snprintf(name, sizeof(name), "served_bytes_%s", fs);
	check(name, same(buf, got, module_hosts), "read %ld bytes: %.60s", got, got > 0 ? buf : "");

	snprintf(name, sizeof(name), "served_stat_%s", fs);
	n = stat(vh, &st);
	check(name, !n && st.st_size == (off_t)strlen(module_hosts), "stat rc %d size %lld, module file %zu",
	      n, n ? -1LL : (long long)st.st_size, strlen(module_hosts));

	n = count_entries(ve, "injected.conf", &hits);
	snprintf(name, sizeof(name), "injected_listed_%s", fs);
	check(name, hits == 1 && n == stock_entries + 1, "%d entries, injected.conf listed %d times, stock %d",
	      n, hits, stock_entries);

	got = slurp(vi, buf, sizeof(buf));
	snprintf(name, sizeof(name), "injected_bytes_%s", fs);
	check(name, same(buf, got, module_injected), "read %ld bytes", got);

	{
		const char *const mapped[] = { vh, vi };

		snprintf(name, sizeof(name), "maps_devino_%s", fs);
		maps_check(name, "/proc/self/maps", mapped, 2);
		snprintf(name, sizeof(name), "smaps_devino_%s", fs);
		maps_check(name, "/proc/self/smaps", mapped, 2);
	}

	/* Past EOF at an odd offset ext4 answers 0 before it checks alignment; erofs refuses. */
	{
		long s, v;

		snprintf(vb, sizeof(vb), "%s/etc/a.conf", root);
		s = dio_read(vb, 4097, 512);
		v = dio_read(vh, 4097, 512);
		snprintf(name, sizeof(name), "dio_eof_%s", fs);
		check(name, s == v, "past EOF: stock %ld, served %ld", s, v);
		s = dio_read(vb, 1, 512);
		v = dio_read(vh, 1, 512);
		snprintf(name, sizeof(name), "dio_unaligned_%s", fs);
		check(name, s == v, "offset 1: stock %ld, served %ld", s, v);
		/* 6.18 erofs copies a small file's inline tail for any length. */
		s = dio_read(vb, 0, 100);
		v = dio_read(vh, 0, 100);
		snprintf(name, sizeof(name), "dio_short_%s", fs);
		check(name, s == v, "100 bytes at 0: stock %ld, served %ld", s, v);
	}
	/* The 32-bit encoding is compat-only on stock, so natively it is ENOTTY like any unknown cmd. */
	{
		int s64 = getflags_errno(vb, SMOKE_IOC_GETFLAGS), v64 = getflags_errno(vi, SMOKE_IOC_GETFLAGS);
		int s32 = getflags_errno(vb, SMOKE_IOC32_GETFLAGS), v32 = getflags_errno(vi, SMOKE_IOC32_GETFLAGS);

		snprintf(name, sizeof(name), "ioc_flags_%s", fs);
		check(name, s64 > -1000 && s64 == v64 && s32 == v32, "GETFLAGS errno stock %d injected %d, 32-bit stock %d injected %d",
		      s64, v64, s32, v32);
	}
}

/* The one known divergence the engine fixer is closing (engine-oracles-1): SEEK_END on a
 * hijacked erofs directory answers the stock size while stat answers the merged one. */
static void seek_end_check(const char *dir, const char *name)
{
	struct stat st;
	off_t end;
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if (fd < 0) {
		check(name, 0, "open %s: %s", dir, strerror(errno));
		return;
	}
	if (fstat(fd, &st)) {
		check(name, 0, "fstat: %s", strerror(errno));
		close(fd);
		return;
	}
	end = lseek(fd, 0, SEEK_END);
	check(name, end == st.st_size, "st_size %lld, lseek(SEEK_END) %lld", (long long)st.st_size,
	      (long long)end);
	close(fd);
}

/* A listing read from `at` with this buffer, as text: name, type and d_off of each entry, then
 * where the read ended. -errno if it fails. */
static long list_text(const char *dir, size_t bufsz, off_t at, char *out, size_t outsz)
{
	static char buf[32768];
	struct stat st;
	size_t n = 0;
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	long r = -errno, o;

	if (fd < 0)
		return r;
	if (fstat(fd, &st) || lseek(fd, at, SEEK_SET) != at) {
		r = -errno;
		close(fd);
		return r;
	}
	while ((r = syscall(SYS_getdents64, fd, buf, bufsz)) > 0) {
		for (o = 0; o < r && n < outsz;) {
			struct d64 *d = (struct d64 *)(buf + o);

			n += snprintf(out + n, outsz - n, "%s %d %lld\n", d->name, d->type, (long long)d->off);
			o += d->reclen;
		}
		if (n < outsz)
			n += snprintf(out + n, outsz - n, "--\n");
	}
	if (r < 0)
		r = -errno;
	else if (n < outsz)
		r = snprintf(out + n, outsz - n, "end %lld size %lld blocks %lld\n",
			     (long long)lseek(fd, 0, SEEK_CUR), (long long)st.st_size, (long long)st.st_blocks);
	close(fd);
	return r;
}

/* What the engine lists must be what erofs lists for a folder that has the same names. */
static void list_twin_check(const char *name, const char *made, const char *stock)
{
	static const size_t bufs[] = { 120, 1000, 32768 };
	static const off_t at[] = { 0, 1, 12, 30, 56, 4000, 4096, 4100, 5000, 1 << 20 };
	static char a[65536], b[65536];
	size_t i, j, k, l;

	for (i = 0; i < sizeof(bufs) / sizeof(bufs[0]); i++)
		for (j = 0; j < sizeof(at) / sizeof(at[0]); j++) {
			long ra, rb;

			ra = list_text(made, bufs[i], at[j], a, sizeof(a));
			rb = list_text(stock, bufs[i], at[j], b, sizeof(b));
			if (ra > 0 && rb > 0 && !strcmp(a, b))
				continue;
			for (k = l = 0; ra > 0 && rb > 0 && a[k] && a[k] == b[k]; k++)
				if (a[k] == '\n')
					l = k + 1;
			if (ra > 0)
				a[l + strcspn(a + l, "\n")] = 0;
			if (rb > 0)
				b[l + strcspn(b + l, "\n")] = 0;
			check(name, 0, "buffer %zu from %lld: rc %ld \"%.60s\", stock rc %ld \"%.60s\"", bufs[i],
			      (long long)at[j], ra, ra > 0 ? a + l : "", rb, rb > 0 ? b + l : "");
			return;
		}
	check(name, 1, "-");
}

static void list_shape_checks(void)
{
	static const char *const slabs[] = { "vfs_dnode", "vfs_ninfo", "vfs_iops", "vfs_fops" };
	char p[64], seen[64] = "", buf[16];
	struct stat st = {0};
	int rc, hits = 0;
	long got;
	size_t i;

	nm("add", "/v/grow/file120x.apk", "/m/v/inner.txt");
	list_twin_check("list_shape_erofs", "/v/grow", "/v/twin");
	nm("add", "/v/made/in1", "/m/v/moved/in1");
	nm("add", "/v/made/in2", "/m/v/moved/in2");
	list_twin_check("list_shape_made", "/v/made", "/v/pair");
	nm("add", "/v/moved", "/m/v/moved");
	list_twin_check("list_shape_moved", "/v/moved", "/v/pair");

	/* The folder's inode is made before the folder's rule has anything below it. */
	rc = nm("add", "/v/nest", "/m/v/nest");
	count_entries("/v/nest", "orig.txt", &hits);
	rc |= nm("add", "/v/nest/inner.txt", "/m/v/inner.txt");
	count_entries("/v/nest", "inner.txt", &hits);
	got = slurp("/v/nest/inner.txt", buf, sizeof(buf));
	check("nested_rule", !rc && hits == 1 && got == 2, "rc %d, listed %d times, read %ld", rc, hits, got);

	/* An added name that was a file and becomes a folder does not keep the file's mode. */
	rc = nm("add", "/v/etc/retype", "/m/v/inner.txt");
	rc |= stat("/v/etc/retype", &st);
	rc |= nm("add", "/v/etc/retype", "/m/v/nest");
	rc |= stat("/v/etc/retype", &st);
	check("retyped_mode", !rc && S_ISDIR(st.st_mode) && (st.st_mode & 0111) == 0111, "rc %d, mode %o",
	      rc, (unsigned int)st.st_mode);
	nm("del", "/v/etc/retype", NULL);

	/* A stock file that was served as a folder gets stock's mode back as a file. */
	close(open("/m/v/retype.txt", O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
	rc = nm("add", "/v/pair/in1", "/m/v/retype.txt");
	rc |= stat("/v/pair/in1", &st);
	rc |= nm("add", "/v/pair/in1", "/m/v/nest");
	rc |= stat("/v/pair/in1", &st);
	rc |= nm("add", "/v/pair/in1", "/m/v/retype.txt");
	rc |= stat("/v/pair/in1", &st);
	check("retyped_back_mode", !rc && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644, "rc %d, mode %o",
	      rc, (unsigned int)st.st_mode);
	nm("del", "/v/pair/in1", NULL);

	for (i = 0; i < sizeof(slabs) / sizeof(slabs[0]); i++) {
		snprintf(p, sizeof(p), "/sys/kernel/slab/%s", slabs[i]);
		if (!access(p, F_OK))
			snprintf(seen, sizeof(seen), "%s", p);
	}
	check("slab_names", !seen[0], "%s names the engine", seen);
}

/* The size a SEEK_END lock measures from: the largest k for which l_start = -k still lands at
 * or after offset 0. */
static long long lock_size(int fd)
{
	long long lo = 0, hi = 1LL << 40;

	while (lo < hi) {
		long long mid = lo + (hi - lo + 1) / 2;
		struct flock f = { .l_type = F_RDLCK, .l_whence = SEEK_END, .l_start = -mid, .l_len = 1 };

		if (fcntl(fd, F_OFD_GETLK, &f))
			hi = mid - 1;
		else
			lo = mid;
	}
	return lo;
}

static volatile int spin_val, spin_stop, spin_seen, parked;
static int spin_bad;
static const char *park_at;

static void *spin_reader(void *a)
{
	(void)a;
	while (!spin_stop)
		if (spin_val == spin_bad)
			spin_seen = 1;
	return NULL;
}

/* Parks in open() of a FIFO nobody writes to. */
static void *park_fifo(void *a)
{
	int fd;

	(void)a;
	__sync_fetch_and_add(&parked, 1);
	fd = open(park_at, O_RDONLY | O_CLOEXEC);
	if (fd >= 0)
		close(fd);
	return NULL;
}

/* Parks in F_OFD_SETLKW behind a lock the caller itself holds. */
static void *park_lock(void *a)
{
	struct flock f = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	int fd = open(park_at, O_RDWR | O_CLOEXEC);

	(void)a;
	__sync_fetch_and_add(&parked, 1);
	if (fd >= 0) {
		fcntl(fd, F_OFD_SETLKW, &f);
		close(fd);
	}
	return NULL;
}

/* Start n threads in fn and return once all of them are inside it. */
static int park(pthread_t *t, int n, void *(*fn)(void *))
{
	pthread_attr_t at;
	int i, started = 0;

	pthread_attr_init(&at);
	pthread_attr_setstacksize(&at, 64 * 1024);
	parked = 0;
	for (i = 0; i < n; i++)
		if (!pthread_create(&t[i], &at, fn, NULL))
			started++;
		else
			t[i] = 0;
	while (parked < started)
		usleep(10000);
	usleep(300000);
	pthread_attr_destroy(&at);
	return started;
}

/* How many of this process's other threads are blocked in syscall nr, polled until want of
 * them are or 10 s pass. park() counts a thread before it makes the call, so a slow boot
 * could ask a guard again with the pool not yet full and pass without testing anything.
 * The task files are root's after the setuid, so the process is made dumpable meanwhile. */
static int blocked_in(long nr, int want)
{
	char p[64], b[64];
	int n = 0, self = (int)syscall(SYS_gettid);
	time_t end = time(NULL) + 10;

	prctl(PR_SET_DUMPABLE, 1);
	for (;;) {
		DIR *d = opendir("/proc/self/task");
		struct dirent *e;

		if (!d)
			break;
		n = 0;
		while ((e = readdir(d))) {
			int tid = atoi(e->d_name), fd;
			long got;
			ssize_t r;

			if (tid <= 0 || tid == self)
				continue;
			snprintf(p, sizeof(p), "/proc/self/task/%d/syscall", tid);
			fd = open(p, O_RDONLY | O_CLOEXEC);
			if (fd < 0)
				continue;
			r = read(fd, b, sizeof(b) - 1);
			close(fd);
			if (r <= 0)
				continue;
			b[r] = 0;
			if (sscanf(b, "%ld", &got) == 1 && got == nr)
				n++;
		}
		closedir(d);
		if (n >= want || time(NULL) > end)
			break;
		usleep(20000);
	}
	prctl(PR_SET_DUMPABLE, 0);
	return n;
}

static void unpark(pthread_t *t, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (t[i])
			pthread_join(t[i], NULL);
}

#define FIFO_PARKED 520 /* past do_filp_open's 512 instances */
#define LOCK_PARKED 72  /* past fcntl_setlk's 64 */

/* The checks a hidden child runs against what the LKM's kretprobes guard. A full instance
 * pool runs neither handler, so each guard is asked again while the caller has parked more
 * calls in the probed function than the pool holds. */
static void hidden_pool_checks(int builtin)
{
	static pthread_t t[FIFO_PARKED];
	struct flock q = { .l_type = F_RDLCK, .l_whence = SEEK_END,
			   .l_start = -(off_t)strlen(stock_hosts) - 1, .l_len = 1 };
	int fd, lk, n, b, e, w;

	/* F_OFD_SETLKW waiters behind the child's own lock, then the SEEK_END query through
	 * fcntl_setlk: stock refuses it (EINVAL), measured from the module copy it is valid. */
	park_at = "/tmp/hn/lk";
	lk = open(park_at, O_RDWR | O_CLOEXEC);
	if (lk >= 0) {
		struct flock own = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
		struct flock un = { .l_type = F_UNLCK, .l_whence = SEEK_SET };

		fcntl(lk, F_OFD_SETLK, &own);
		n = park(t, LOCK_PARKED, park_lock);
		b = blocked_in(SYS_fcntl, n);
		fd = open("/v/etc/hosts", O_RDONLY | O_CLOEXEC);
		e = fd < 0 ? errno : fcntl(fd, F_OFD_SETLK, &q) ? errno : 0;
		if (fd >= 0)
			close(fd);
		fcntl(lk, F_OFD_SETLK, &un);
		unpark(t, LOCK_PARKED);
		close(lk);
		say("%s setlkw_pool_hidden %d waiters parked, %d blocked in fcntl, before-start SETLK errno %d (stock EINVAL)",
		    n == LOCK_PARKED && b == LOCK_PARKED && e == EINVAL ? "ok" : "bad", n, b, e);
	} else {
		say("bad setlkw_pool_hidden open %s: %s", park_at, strerror(errno));
	}
	if (builtin)
		return;

	/* FIFO opens with no writer, then an O_PATH open of a ghost-hidden path. */
	park_at = "/tmp/hn/f";
	if (mkfifo(park_at, 0600) && errno != EEXIST) {
		say("bad fifo_pool_hidden mkfifo: %s", strerror(errno));
		return;
	}
	n = park(t, FIFO_PARKED, park_fifo);
	b = blocked_in(SYS_openat, n);
	fd = open("/tmp/g/x", O_PATH | O_CLOEXEC);
	e = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	w = open(park_at, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
	unpark(t, FIFO_PARKED);
	if (w >= 0)
		close(w);
	say("%s fifo_pool_hidden %d opens parked, %d blocked in openat, O_PATH of a hidden path errno %d (stock ENOENT)",
	    n == FIFO_PARKED && b == FIFO_PARKED && e == ENOENT ? "ok" : "bad", n, b, e);
}

/* Each call on the hidden /tmp/g/x answers what it does on the never-made /tmp/g/n. */
static int g_access(const char *x) { return access(x, F_OK); }
static int g_mkdir(const char *x) { return mkdir(x, 0700); }
static int g_mknod(const char *x) { return mknod(x, S_IFIFO | 0600, 0); }
static int g_symlink(const char *x) { return symlink("t", x); }
static int g_unlink(const char *x) { return unlink(x); }
static int g_rmdir(const char *x) { return rmdir(x); }
static int g_rename(const char *x) { return rename(x, "/tmp/g/z"); }
static int g_link(const char *x) { return link(x, "/tmp/g/z"); }

static int g_readlink(const char *x)
{
	char b[8];

	return readlink(x, b, sizeof(b)) < 0 ? -1 : 0;
}

static int g_getxattr(const char *x)
{
	char b[8];

	return getxattr(x, "user.x", b, sizeof(b)) < 0 ? -1 : 0;
}

static int g_slash(const char *x)
{
	char b[64];
	struct stat s;

	snprintf(b, sizeof(b), "%s/", x);
	return stat(b, &s);
}

static int g_dot(const char *x)
{
	char b[64];
	int fd;

	snprintf(b, sizeof(b), "/tmp/g/./%s", strrchr(x, '/') + 1);
	fd = open(b, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd >= 0)
		close(fd);
	return fd < 0 ? -1 : 0;
}

static int g_excl(const char *x)
{
	int fd = open(x, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	if (fd >= 0)
		close(fd);
	return fd < 0 ? -1 : 0;
}

static int g_open(const char *x, int fl)
{
	int fd = open(x, fl | O_CLOEXEC, 0600);

	if (fd >= 0)
		close(fd);
	return fd < 0 ? -1 : 0;
}

static void ghost_rows_check(void)
{
	static const struct { const char *what; int (*fn)(const char *); } row[] = {
		{ "access", g_access }, { "stat/", g_slash }, { "mkdir", g_mkdir },
		{ "mknod", g_mknod }, { "symlink", g_symlink }, { "unlink", g_unlink },
		{ "rmdir", g_rmdir }, { "rename", g_rename }, { "link", g_link },
		{ "/./", g_dot }, { "readlink", g_readlink }, { "getxattr", g_getxattr },
	};
	char got[512] = "";
	size_t i, o = 0;
	int bad = 0;

	for (i = 0; i < sizeof(row) / sizeof(row[0]); i++) {
		int p = row[i].fn("/tmp/g/x") ? errno : 0;
		int n = row[i].fn("/tmp/g/n") ? errno : 0;

		if (p != n) {
			bad++;
			o += snprintf(got + o, sizeof(got) - o, " %s %d/%d", row[i].what, p, n);
			if (o >= sizeof(got))
				o = sizeof(got) - 1;
		}
	}
	/* On the read-only /x, where the absent name answers EROFS. */
	{
		int p = g_excl("/x/etc/fstab.stub") ? errno : 0;
		int n = g_excl("/x/etc/zz_never") ? errno : 0;

		if (p != n) {
			bad++;
			o += snprintf(got + o, sizeof(got) - o, " excl-ro %d/%d", p, n);
			if (o >= sizeof(got))
				o = sizeof(got) - 1;
		}
	}
	/* A symlink to the hidden name is what an open that does not follow it finds. */
	{
		static const int fl[] = { O_RDONLY | O_NOFOLLOW, O_WRONLY | O_CREAT | O_EXCL,
					  O_RDONLY | O_DIRECTORY | O_NOFOLLOW };

		for (i = 0; i < sizeof(fl) / sizeof(fl[0]); i++) {
			int p = g_open("/tmp/gl/lh", fl[i]) ? errno : 0;
			int n = g_open("/tmp/gl/ln", fl[i]) ? errno : 0;

			if (p != n) {
				bad++;
				o += snprintf(got + o, sizeof(got) - o, " link%zu %d/%d", i, p, n);
				if (o >= sizeof(got))
					o = sizeof(got) - 1;
			}
		}
	}
	say("%s ghost_rows_hidden %zu rows, %d differ (hidden/never errno):%s", bad ? "bad" : "ok",
	    sizeof(row) / sizeof(row[0]) + 4, bad, got);
}

static int g_creat(const char *x) { return g_open(x, O_WRONLY | O_CREAT); }
static int g_opath(const char *x) { return g_open(x, O_PATH); }
static int g_rdonly(const char *x) { return g_open(x, O_RDONLY); }

static int g_stat(const char *x)
{
	struct stat s;

	return stat(x, &s);
}

static int g_status(const char *x)
{
	char b[64];

	snprintf(b, sizeof(b), "%s/status", x);
	return g_open(b, O_RDONLY);
}

static int g_creat_slash(const char *x)
{
	char b[64];

	snprintf(b, sizeof(b), "%s/", x);
	return g_open(b, O_RDONLY | O_CREAT);
}

struct g_row {
	const char *what;
	int (*fn)(const char *);
};

/* How many rows answer a and b differently; which ones is appended to got. */
static int rows_differ(const struct g_row *row, size_t n, const char *a, const char *b, char *got,
		       size_t len)
{
	size_t i, o = strlen(got);
	int bad = 0;

	for (i = 0; i < n; i++) {
		int x = row[i].fn(a) ? errno : 0;
		int y = row[i].fn(b) ? errno : 0;

		if (x == y)
			continue;
		bad++;
		if (o < len)
			o += snprintf(got + o, len - o, " %s(%s) %d/%d", row[i].what, a, x, y);
	}
	return bad;
}

static pid_t concealed_pid = -1, other_pid = -1;

/* /tmp/p is a /proc with hidepid=2, as Android mounts it: a concealed uid's pid there answers
 * what any other app's does. "<pid>/" under O_CREAT is EISDIR before anything is looked up. */
static void proc_pid_check(void)
{
	static const struct g_row row[] = {
		{ "stat", g_stat }, { "access", g_access }, { "open", g_rdonly },
		{ "O_PATH", g_opath }, { "O_CREAT", g_creat }, { "O_EXCL", g_excl },
		{ "O_CREAT/", g_creat_slash }, { "mkdir", g_mkdir }, { "rmdir", g_rmdir },
		{ "unlink", g_unlink }, { "rename", g_rename }, { "link", g_link },
		{ "readlink", g_readlink }, { "status", g_status },
	};
	static const struct g_row slash[] = { { "O_CREAT/", g_creat_slash } };
	char a[64], b[64], got[512] = "";
	int bad;

	if (concealed_pid <= 0 || other_pid <= 0) {
		say("bad proc_pid_hidden no sleepers: %d %d", concealed_pid, other_pid);
		return;
	}
	snprintf(a, sizeof(a), "/tmp/p/%d", concealed_pid);
	snprintf(b, sizeof(b), "/tmp/p/%d", other_pid);
	if (g_stat("/tmp/p/self") || !g_stat(b)) {
		say("bad proc_pid_hidden /tmp/p is not a hidepid=2 /proc");
		return;
	}
	bad = rows_differ(row, sizeof(row) / sizeof(row[0]), a, b, got, sizeof(got));
	snprintf(a, sizeof(a), "/proc/%d", concealed_pid);
	bad += rows_differ(slash, 1, a, "/proc/4000000", got, sizeof(got));
	bad += rows_differ(slash, 1, "/tmp/own", "/tmp/never", got, sizeof(got));
	bad += rows_differ(slash, 1, "/tmp/g/x", "/tmp/g/n", got, sizeof(got));
	say("%s proc_pid_hidden %d differ (concealed/other or absent errno):%s", bad ? "bad" : "ok",
	    bad, got);
}

static int g_rename_onto(const char *from, const char *to, unsigned int flags)
{
	return (int)syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, flags);
}

static int g_noreplace(const char *x) { return g_rename_onto("/tmp/g/src", x, 1); }
static int g_exchange(const char *x) { return g_rename_onto("/tmp/g/src", x, 2); }
static int g_noreplace_dir(const char *x) { return g_rename_onto("/tmp/g/sd", x, 1); }
static int g_exchange_dir(const char *x) { return g_rename_onto("/tmp/g/sd", x, 2); }
static int g_noreplace_none(const char *x) { return g_rename_onto("/tmp/g/n2", x, 1); }
static int g_exchange_none(const char *x) { return g_rename_onto("/tmp/g/n2", x, 2); }
static int g_noreplace_ro(const char *x) { return g_rename_onto("/x/etc/hosts", x, 1); }

/* renameat2() onto a hidden name, and removing one spelled with a trailing slash. */
static void rename_onto_check(void)
{
	static const struct g_row onto[] = {
		{ "noreplace", g_noreplace }, { "exchange", g_exchange },
		{ "noreplace-dir", g_noreplace_dir }, { "exchange-dir", g_exchange_dir },
		{ "noreplace-none", g_noreplace_none }, { "exchange-none", g_exchange_none },
	};
	static const struct g_row ro[] = { { "noreplace-ro", g_noreplace_ro } };
	static const struct g_row gone[] = {
		{ "unlink", g_unlink }, { "rmdir", g_rmdir }, { "rename", g_rename },
	};
	char got[512] = "";
	int bad;

	bad = rows_differ(onto, sizeof(onto) / sizeof(onto[0]), "/tmp/g/x", "/tmp/g/n", got, sizeof(got));
	bad += rows_differ(onto, sizeof(onto) / sizeof(onto[0]), "/tmp/g/x/", "/tmp/g/n/", got, sizeof(got));
	bad += rows_differ(onto, sizeof(onto) / sizeof(onto[0]), "/tmp/own", "/tmp/never", got, sizeof(got));
	bad += rows_differ(ro, 1, "/x/etc/fstab.stub", "/x/etc/zz_never", got, sizeof(got));
	say("%s rename_onto_hidden %d differ (hidden/never errno):%s", bad ? "bad" : "ok", bad, got);

	got[0] = 0;
	bad = rows_differ(gone, 3, "/x/etc/fstab.stub/", "/x/etc/zz_never/", got, sizeof(got));
	bad += rows_differ(gone, 3, "/x/etc/fstab.stub", "/x/etc/zz_never", got, sizeof(got));
	bad += rows_differ(gone, 3, "/tmp/g/x/", "/tmp/g/n/", got, sizeof(got));
	bad += rows_differ(gone, 3, "/tmp/own/", "/tmp/never/", got, sizeof(got));
	say("%s remove_slash_hidden %d differ (hidden/never errno):%s", bad ? "bad" : "ok", bad, got);
}

/* access() of a hidden path while more threads than a kretprobe pool holds walk paths. */
#define FLOOD_THREADS 600
static volatile int flood_stop;
static char flood_path[4000];

static void *flood_spin(void *a)
{
	(void)a;
	__sync_fetch_and_add(&parked, 1);
	while (!flood_stop)
		access(flood_path, F_OK);
	return NULL;
}

static void flood_check(void)
{
	static pthread_t t[FLOOD_THREADS];
	long tries = 0, leaks = 0;
	size_t o = 0;
	time_t end;
	int n, i;

	flood_path[o++] = '/';
	while (o + 10 < sizeof(flood_path)) {
		flood_path[o++] = '.';
		flood_path[o++] = '/';
	}
	strcpy(flood_path + o, "tmp");
	flood_stop = 0;
	n = park(t, FLOOD_THREADS, flood_spin);
	for (end = time(NULL) + 5; time(NULL) < end; tries++)
		if (access("/tmp/g/x", F_OK) == 0)
			leaks++;
	flood_stop = 1;
	for (i = 0; i < FLOOD_THREADS; i++)
		if (t[i])
			pthread_join(t[i], NULL);
	say("%s flood_hidden %d threads, access of a hidden path 0 in %ld of %ld tries",
	    n == FLOOD_THREADS && tries && !leaks ? "ok" : "bad", n, leaks, tries);
}

/* /tmp/bm/<n> are binds of the hidden /tmp/g/x, so their mountinfo lines are hidden too, also
 * while 600 threads read mountinfo. On two qemu vCPUs this did not drain the old kretprobe
 * pool, so it checks the hiding under load, not the pool. */
#define MI_BINDS 128
static int mi_shows_bind(void)
{
	static char b[65536];
	size_t o = 0;
	ssize_t n;
	int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	while (o < sizeof(b) - 1 && (n = read(fd, b + o, sizeof(b) - 1 - o)) > 0)
		o += n;
	close(fd);
	b[o] = 0;
	return strstr(b, " /tmp/bm/") != NULL;
}

static void *mi_spin(void *a)
{
	char b[4096];

	(void)a;
	__sync_fetch_and_add(&parked, 1);
	while (!flood_stop) {
		int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);

		if (fd < 0)
			continue;
		while (read(fd, b, sizeof(b)) > 0)
			;
		close(fd);
	}
	return NULL;
}

static void mountinfo_check(void)
{
	static pthread_t t[FLOOD_THREADS];
	long tries = 0, leaks = 0;
	time_t end;
	int n, i, plain = mi_shows_bind();

	flood_stop = 0;
	n = park(t, FLOOD_THREADS, mi_spin);
	for (end = time(NULL) + 5; time(NULL) < end; tries++)
		if (mi_shows_bind())
			leaks++;
	flood_stop = 1;
	for (i = 0; i < FLOOD_THREADS; i++)
		if (t[i])
			pthread_join(t[i], NULL);
	say("%s mountinfo_hidden bind line %d, %d threads, shown in %ld of %ld reads",
	    !plain && n == FLOOD_THREADS && tries && !leaks ? "ok" : "bad", plain, n, leaks, tries);
}

/* statmount(2) and listmount(2), 6.8+, read the mount tree without the three procfs
 * handlers, so they must agree with mountinfo on their own: the /tmp/bm binds are absent
 * from listmount, and every id in the namespace's range that this uid was not given
 * answers statmount and listmount ENOENT, as an unused id does, never EPERM. Root's
 * view is taken before the uid change. Raw syscalls with the uapi structs copied. */
#define SM_NR_STATMOUNT 457
#define SM_NR_LISTMOUNT 458
#define SM_LSMT_ROOT (~0ULL)
#define SM_MNT_POINT 0x10
#define SM_IDS 1024

struct sm_req {
	unsigned int size, spare;
	unsigned long long mnt_id, param;
};

struct sm_buf {
	unsigned int size, opts;
	unsigned long long mask;
	unsigned int dev_major, dev_minor;
	unsigned long long magic;
	unsigned int sb_flags, fs_type;
	unsigned long long mnt_id, parent_id;
	unsigned int id_old, parent_id_old;
	unsigned long long attr, propagation, peer_group, master, propagate_from;
	unsigned int mnt_root, mnt_point;
	unsigned long long ns_id, spare2[49];
	char str[512];
};

static unsigned long long sm_root_ids[SM_IDS], sm_bind_ids[MI_BINDS];
static long sm_nroot = -1, sm_root_errno, sm_nbind;

static long sm_list(unsigned long long parent, unsigned long long *ids, size_t nr)
{
	struct sm_req r = { .size = 24, .mnt_id = parent };

	return syscall(SM_NR_LISTMOUNT, &r, ids, nr, 0);
}

static long sm_stat(unsigned long long id, struct sm_buf *b)
{
	struct sm_req r = { .size = 24, .mnt_id = id, .param = SM_MNT_POINT };

	return syscall(SM_NR_STATMOUNT, &r, b, sizeof(*b), 0);
}

static void statmount_root_scan(void)
{
	static struct sm_buf b;
	long i;

	sm_nroot = sm_list(SM_LSMT_ROOT, sm_root_ids, SM_IDS);
	if (sm_nroot < 0) {
		sm_root_errno = errno;
		return;
	}
	for (i = 0; i < sm_nroot && sm_nbind < MI_BINDS; i++)
		if (sm_stat(sm_root_ids[i], &b) >= 0 && (b.mask & SM_MNT_POINT) &&
		    !strncmp(b.str + b.mnt_point, "/tmp/bm/", 8))
			sm_bind_ids[sm_nbind++] = sm_root_ids[i];
}

static int sm_has(const unsigned long long *ids, long n, unsigned long long id)
{
	long i;

	for (i = 0; i < n; i++)
		if (ids[i] == id)
			return 1;
	return 0;
}

static void statmount_check(void)
{
	static unsigned long long ids[SM_IDS], one[1];
	static struct sm_buf b;
	unsigned long long lo = ~0ULL, hi = 0, id;
	long n, i, binds = 0, swept = 0, bad = 0, ctl_stat, ctl_list, mi = 0;
	int first_errno = 0;
	char line[512];
	FILE *f;

	if (sm_nroot < 0) {
		say("%s statmount_hidden listmount as root: %s", sm_root_errno == ENOSYS ? "ok" : "bad",
		    sm_root_errno == ENOSYS ? "ENOSYS, this kernel has no listmount" : strerror(sm_root_errno));
		return;
	}
	n = sm_list(SM_LSMT_ROOT, ids, SM_IDS);
	if (n < 0) {
		say("bad statmount_hidden listmount: %s", strerror(errno));
		return;
	}
	for (i = 0; i < n; i++)
		binds += sm_has(sm_bind_ids, sm_nbind, ids[i]);
	for (i = 0; i < sm_nroot; i++) {
		lo = sm_root_ids[i] < lo ? sm_root_ids[i] : lo;
		hi = sm_root_ids[i] > hi ? sm_root_ids[i] : hi;
	}
	for (id = lo; id <= hi && hi - lo < 100000; id++) {
		if (sm_has(ids, n, id))
			continue;
		swept++;
		if (sm_stat(id, &b) >= 0 || errno != ENOENT ||
		    sm_list(id, one, 1) >= 0 || errno != ENOENT) {
			if (!bad++)
				first_errno = errno;
		}
	}
	/* The root mount: still there to this uid, so nothing visible is over-hidden. */
	ctl_stat = n ? sm_stat(ids[0], &b) : -1;
	ctl_list = n ? sm_list(ids[0], one, 1) : -1;
	f = fopen("/proc/self/mountinfo", "re");
	while (f && fgets(line, sizeof(line), f))
		mi += strchr(line, '\n') != NULL;
	if (f)
		fclose(f);
	say("%s statmount_hidden root %ld mounts with %ld binds, this uid %ld with %ld binds, mountinfo %ld lines; "
	    "%ld ids not given, %ld not ENOENT (first errno %d); visible mount statmount %ld listmount %ld",
	    sm_nbind && !binds && n <= sm_nroot - sm_nbind && n == mi && swept >= sm_nbind && !bad &&
	    ctl_stat >= 0 && ctl_list >= 0 ? "ok" : "bad",
	    sm_nroot, sm_nbind, n, binds, mi, swept, bad, first_errno, ctl_stat, ctl_list);
}

static int map_link(void *at, char *out, size_t outsz)
{
	char p[96];
	ssize_t n;

	snprintf(p, sizeof(p), "/proc/self/map_files/%lx-%lx", (unsigned long)at, (unsigned long)at + 4096);
	n = readlink(p, out, outsz - 1);
	if (n < 0)
		return -errno;
	out[n] = 0;
	return 0;
}

static int map_links_as(uid_t uid, void *h, void *v, int *eh, int *ev, char *a, char *b)
{
	struct { int eh, ev; char a[PATH_MAX], b[PATH_MAX]; } r = { 1, 1, "", "" };
	int p[2], st;
	pid_t pid;

	if (pipe(p))
		return -errno;
	pid = fork();
	if (pid < 0)
		return -errno;
	if (pid == 0) {
		close(p[0]);
		if (!prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP) && !setresuid(uid, uid, uid) &&
		    !prctl(PR_SET_DUMPABLE, 1)) {
			r.eh = map_link(h, r.a, sizeof(r.a));
			r.ev = map_link(v, r.b, sizeof(r.b));
		} else {
			r.eh = r.ev = -errno;
		}
		if (write(p[1], &r, sizeof(r)) != sizeof(r))
			_exit(1);
		_exit(0);
	}
	close(p[1]);
	st = read(p[0], &r, sizeof(r)) == sizeof(r) ? 0 : -EIO;
	close(p[0]);
	waitpid(pid, NULL, 0);
	*eh = r.eh;
	*ev = r.ev;
	memcpy(a, r.a, PATH_MAX);
	memcpy(b, r.b, PATH_MAX);
	return st;
}

static void map_files_check(void)
{
	char a[PATH_MAX] = "", b[PATH_MAX] = "", ra[PATH_MAX] = "", rb[PATH_MAX] = "";
	void *h = MAP_FAILED, *v = MAP_FAILED;
	int fh, fv, eh = 1, ev = 1, reh = 1, rev = 1, rc, cr = -1;

	mkdir("/tmp/ph", 0700);
	fh = open("/tmp/ph/hidden.bin", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	fv = open("/tmp/shown.bin", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fh >= 0 && fv >= 0 && !ftruncate(fh, 4096) && !ftruncate(fv, 4096)) {
		h = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fh, 0);
		v = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fv, 0);
	}
	rc = nm("k", "p", "+/tmp/ph/");
	if (!rc && h != MAP_FAILED && v != MAP_FAILED) {
		reh = map_link(h, ra, sizeof(ra));
		rev = map_link(v, rb, sizeof(rb));
		cr = map_links_as(2000, h, v, &eh, &ev, a, b);
	}
	check("map_files_root_exempt", !rc && !reh && !strcmp(ra, "/tmp/ph/hidden.bin") && !rev &&
	      !strcmp(rb, "/tmp/shown.bin"),
	      "rule rc %d, hidden link %d %s, shown link %d %s", rc, reh, ra, rev, rb);
	check("map_files_hidden", !rc && !cr && eh == -ENOENT && !ev && !strcmp(b, "/tmp/shown.bin"),
	      "rule rc %d, uid 2000 child %d, hidden link %d %s, shown link %d %s", rc, cr, eh, a, ev, b);
	nm("k", "p", "-");
	if (h != MAP_FAILED)
		munmap(h, 4096);
	if (v != MAP_FAILED)
		munmap(v, 4096);
	if (fh >= 0)
		close(fh);
	if (fv >= 0)
		close(fv);
}

/* The ghost open guard: a spelling no rule names (`//`) still resolves to a hidden file, and
 * refusing it must leave no trace: no inotify event, no truncation. And a directory a
 * concealed uid owns is absent to stat and to open(O_PATH) alike. */
static void hidden_ghost_checks(void)
{
	char ev[4096];
	struct stat s;
	ssize_t got;
	int in, fd, e, es, eo;

	in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (in < 0 || inotify_add_watch(in, "/tmp/g", IN_ALL_EVENTS) < 0) {
		say("bad open_guard_quiet_hidden inotify: %s", strerror(errno));
	} else {
		fd = open("/tmp/g//x", O_RDWR | O_TRUNC | O_CLOEXEC);
		e = fd < 0 ? errno : 0;
		if (fd >= 0)
			close(fd);
		got = read(in, ev, sizeof(ev));
		say("%s open_guard_quiet_hidden open errno %d (stock ENOENT), %zd bytes of inotify events",
		    e == ENOENT && got < 0 ? "ok" : "bad", e, got);
	}
	if (in >= 0)
		close(in);

	/* Refused before any file exists, so only the name can answer it. */
	fd = open("/tmp/g/x", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	e = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	say("%s ghost_errno_hidden open(O_DIRECTORY) errno %d (stock ENOENT, ENOTDIR names the file)",
	    e == ENOENT ? "ok" : "bad", e);

	es = stat("/tmp/own", &s) ? errno : 0;
	fd = open("/tmp/own", O_PATH | O_CLOEXEC);
	eo = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	say("%s opath_owner_hidden stat errno %d, O_PATH errno %d (stock ENOENT both)",
	    es == ENOENT && eo == ENOENT ? "ok" : "bad", es, eo);

	/* O_CREAT of an absent name is the directory's to refuse: root's 0755 /tmp/g. */
	fd = open("/tmp/g/x", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	e = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	fd = open("/tmp/g/x", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	eo = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	say("%s ghost_creat_hidden O_CREAT errno %d, O_EXCL errno %d (stock EACCES both)",
	    e == EACCES && eo == EACCES ? "ok" : "bad", e, eo);

	/* A failed open never reaches the open check: only the inode the walk stopped on says
	 * whose it is. /tmp is root's 0755, so O_CREAT there is refused. */
	fd = open("/tmp/own", O_RDWR | O_CLOEXEC);
	e = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	fd = open("/tmp/own", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	eo = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	fd = open("/tmp/own", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	es = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	say("%s owner_errno_hidden O_RDWR errno %d, O_EXCL errno %d, O_CREAT errno %d (stock ENOENT, EACCES, EACCES)",
	    e == ENOENT && eo == EACCES && es == EACCES ? "ok" : "bad", e, eo, es);

	/* A hidden name under a root-only directory: searching that directory is what fails,
	 * for this name and every sibling alike. */
	fd = open("/tmp/q/y", O_RDONLY | O_CLOEXEC);
	e = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	fd = open("/tmp/q/zzz", O_RDONLY | O_CLOEXEC);
	eo = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	say("%s ghost_unsearchable_hidden hidden name errno %d, sibling errno %d (stock EACCES both)",
	    e == EACCES && eo == EACCES ? "ok" : "bad", e, eo);
	ghost_rows_check();
	proc_pid_check();
	rename_onto_check();
	flood_check();
	mountinfo_check();
	statmount_check();
}

/* What a uid on the hide list sees, from a child that has dropped to it. */
struct nm_open_how {
	unsigned long long flags, mode, resolve;
};

static int cached_open_errno(const char *path, int flags)
{
	struct nm_open_how h = { .flags = (unsigned long long)(flags | O_CLOEXEC), .resolve = 0x20 };
	long fd = syscall(437, AT_FDCWD, path, &h, sizeof(h));	/* openat2, RESOLVE_CACHED */

	if (fd < 0)
		return errno;
	close((int)fd);
	return 0;
}

/* openat2(RESOLVE_CACHED) answers from the dcache alone, and a name hidden from this caller
 * must read what a missing one does after the same stat(). That is ENOENT for O_RDONLY, which
 * also shows the control was cached; O_DIRECTORY reads EAGAIN for both on 5.15 GKI. Before
 * 5.12 the flag is EINVAL (and openat2 ENOSYS before 5.6) for any name: nothing to tell. */
static int ovl_eagain;	/* 5.10 answers an app EAGAIN for any name on overlayfs, rules or not */

static int cached_open_check(const char *check_name, const char *hidden, const char *missing)
{
	static const int fl[] = { O_RDONLY, O_WRONLY, O_RDONLY | O_DIRECTORY };
	char got[64];
	size_t o = 0;
	struct stat s;
	int i, ok = 1;

	stat(hidden, &s);
	stat(missing, &s);
	for (i = 0; i < 3; i++) {
		int a = cached_open_errno(hidden, fl[i]), b = cached_open_errno(missing, fl[i]);

		ok &= a == b && (i || b == ENOENT || b == EINVAL || b == ENOSYS ||
				 (ovl_eagain && b == EAGAIN && !strncmp(missing, "/o/", 3)));
		o += snprintf(got + o, sizeof(got) - o, " %d/%d", a, b);
	}
	say("%s %s errno hidden/missing for RDONLY WRONLY DIRECTORY:%s", ok ? "ok" : "bad", check_name, got);
	return ok;
}

/* A served open, read and close of an added name and of a stock sibling, under an inotify
 * watch on their directory: only the sibling may be named, since the watcher could be a
 * caller the added name is hidden from. */
static void inotify_added_check(void)
{
	static const char *const names[] = { "/v/etc/injected.conf", "/v/etc/a.conf" };
	char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
	int in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC), w, i, added = 0, stock = 0, served = 0;
	ssize_t n;

	if (in < 0) {
		check("inotify_added_quiet", 0, "inotify_init1: %s", strerror(errno));
		return;
	}
	w = inotify_add_watch(in, "/v/etc", IN_OPEN | IN_ACCESS | IN_CLOSE);
	for (i = 0; w >= 0 && i < 2; i++) {
		int fd = open(names[i], O_RDONLY | O_CLOEXEC);

		if (fd >= 0) {
			if (read(fd, buf, 1) < 0)
				say("NMSMOKE INFO read %s: %s", names[i], strerror(errno));
			else
				served += !i;
			close(fd);
		}
	}
	while (w >= 0 && (n = read(in, buf, sizeof(buf))) > 0) {
		char *q = buf;

		while (q < buf + n) {
			struct inotify_event *ev = (struct inotify_event *)q;

			if (ev->len && !strcmp(ev->name, "injected.conf"))
				added++;
			else if (ev->len && !strcmp(ev->name, "a.conf"))
				stock++;
			q += sizeof(*ev) + ev->len;
		}
	}
	check("inotify_added_quiet", w >= 0 && served && !added && stock,
	      "watch %d, injected.conf read %d, events naming it %d, a.conf %d", w < 0 ? -errno : w, served,
	      added, stock);
	close(in);
}

/* Two names this caller sees, both stat()ed first: openat2(RESOLVE_CACHED) answers them
 * alike, an fd for O_RDONLY. EINVAL or ENOSYS for both where the kernel has no RESOLVE_CACHED. */
static int cached_open_same(const char *check_name, const char *a, const char *b)
{
	static const int fl[] = { O_RDONLY, O_WRONLY, O_RDONLY | O_DIRECTORY };
	char got[64];
	size_t o = 0;
	struct stat s;
	int i, ok = 1;

	stat(a, &s);
	stat(b, &s);
	for (i = 0; i < 3; i++) {
		int x = cached_open_errno(a, fl[i]), y = cached_open_errno(b, fl[i]);

		ok &= x == y && (i || x == 0 || x == EINVAL || x == ENOSYS ||
				 (ovl_eagain && x == EAGAIN && !strncmp(b, "/o/", 3)));
		o += snprintf(got + o, sizeof(got) - o, " %d/%d", x, y);
	}
	say("%s %s errno whited-out/stock for RDONLY WRONLY DIRECTORY:%s", ok ? "ok" : "bad", check_name, got);
	return ok;
}

static int add_public(const char *v, const char *r)
{
	char *argv[] = { "/bin/nm", "add", "--public", (char *)v, (char *)r, NULL };
	char out[512];
	int rc = run(argv, out, sizeof(out));

	if (rc)
		say("NMSMOKE INFO nm add --public %s -> rc %d: %s", v, rc, out);
	return rc;
}

/* fn() in a child running as uid; its return value (0..255), or -1. */
static int as_uid(uid_t uid, int (*fn)(void))
{
	pid_t pid = fork();
	int st;

	if (pid == 0) {
		if (setgid(uid) || setuid(uid))
			_exit(255);
		_exit(fn());
	}
	if (pid < 0 || waitpid(pid, &st, 0) < 0 || !WIFEXITED(st))
		return -1;
	return WEXITSTATUS(st);
}

/* A public file a module adds, and the folder made for it, answer getxattr() as their stock
 * siblings do. The module file carries a user.smoke of its own (f2fs has system.advise). */
static int xattr_public_differs(void)
{
	static const char *const names[] = { "system.advise", "user.smoke", "user.fadvise", "x.y",
					     "system.posix_acl_access", "security.capability" };
	static const char *const pairs[][2] = {
		{ "/o/app/Mod/Mod.apk", "/o/app/Stock/Stock.apk" }, { "/o/app/Mod", "/o/app/Stock" },
		{ "/o/repl.bin", "/o/stock.bin" },
		{ "/v/app/Mod/Mod.apk", "/v/app/Stock/Stock.apk" }, { "/v/app/Mod", "/v/app/Stock" },
	};
	char b[64];
	size_t i, k;
	int bad = 0;

	for (i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++)
		for (k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
			long m = getxattr(pairs[i][0], names[k], b, sizeof(b));
			int me = m < 0 ? errno : 0;
			long s = getxattr(pairs[i][1], names[k], b, sizeof(b));
			int se = s < 0 ? errno : 0;

			if (m != s || me != se) {
				bad++;
				say("bad xattr_public uid %d %s %s: %ld/%d, stock %ld/%d", (int)getuid(),
				    pairs[i][0], names[k], m, me, s, se);
			}
		}
	return bad;
}

/* An open, read and close of a public added file raises what a stock sibling's does. */
static void inotify_public_check(void)
{
	static const char *const names[] = { "Extra.apk", "Stock.apk" };
	char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event)))), p[64];
	int in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC), w, i, seen[2] = { 0, 0 };
	ssize_t n;

	w = inotify_add_watch(in, "/v/app/Stock", IN_OPEN | IN_ACCESS | IN_CLOSE);
	for (i = 0; i < 2; i++) {
		int fd;

		snprintf(p, sizeof(p), "/v/app/Stock/%s", names[i]);
		fd = open(p, O_RDONLY | O_CLOEXEC);
		if (fd < 0 || read(fd, buf, 1) != 1)
			say("NMSMOKE INFO read %s: %s", p, strerror(errno));
		if (fd >= 0)
			close(fd);
	}
	while (w >= 0 && (n = read(in, buf, sizeof(buf))) > 0) {
		char *q = buf;

		while (q < buf + n) {
			struct inotify_event *ev = (struct inotify_event *)q;

			for (i = 0; i < 2; i++)
				seen[i] += ev->len && !strcmp(ev->name, names[i]);
			q += sizeof(*ev) + ev->len;
		}
	}
	check("inotify_public_added", seen[1] > 0 && seen[0] == seen[1], "events: added public %d, stock %d",
	      seen[0], seen[1]);
	close(in);
}

/* The hidden caller first, so its stock dentries are what the next callers find. */
static int ovl_hidden_child(void)
{
	struct stat r, i, w;
	int re = stat("/o/repl.bin", &r) ? errno : 0, ie = stat("/o/inj2.bin", &i) ? errno : 0;
	int we = stat("/o/wo.bin", &w) ? errno : 0, bad = 0;

	if (re || r.st_size != 6000 || ie != ENOENT || we || w.st_size != 6000) {
		say("bad ovl_hidden repl %d, added %d, whited-out %d", re, ie, we);
		bad |= 1;
	}
	if (!cached_open_same("cached_ovl_hidden", "/o/wo.bin", "/o/stock.bin"))
		bad |= 2;
	if (!cached_open_check("cached_ovl_hidden", "/o/inj2.bin", "/o/never.bin"))
		bad |= 2;
	if (!cached_open_check("cached_gone_hidden", "/v/etc/gone.conf", "/v/etc/never-gone.conf") ||
	    !cached_open_check("cached_gone_hidden", "/o/gone.bin", "/o/never.bin"))
		bad |= 4;
	if (!cached_open_check("cached_moddir_hidden", "/v/app/Mod/nope", "/v/app/Stock/nope") ||
	    !cached_open_check("cached_moddir_hidden", "/o/app/Mod/nope", "/o/app/Stock/nope"))
		bad |= 8;
	stat("/v/etc/b.conf", &w);
	stat("/v/etc/wo/d.conf", &w);
	return bad;
}

static int ovl_served_bad(void)
{
	struct stat r, i, w;
	int re = stat("/o/repl.bin", &r) ? errno : 0, ie = stat("/o/inj2.bin", &i) ? errno : 0;
	int we = stat("/o/wo.bin", &w) ? errno : 0;

	if (!re && r.st_size == 7000 && !ie && i.st_size == 5000 && we == ENOENT)
		return 0;
	say("bad ovl_served uid %d: replaced %d/%lld, added %d, whited-out %d", (int)getuid(), re,
	    re ? -1LL : (long long)r.st_size, ie, we);
	return 1;
}

static int cleared_cached_bad(void)
{
	return !cached_open_same("cached_after_clear", "/v/etc/b.conf", "/v/etc/a.conf") |
	       !cached_open_same("cached_after_clear", "/v/etc/wo/d.conf", "/v/etc/a.conf");
}

static int ovl_stock_eagain(void)
{
	struct stat s;

	return !stat("/o/stock.bin", &s) && cached_open_errno("/o/stock.bin", O_RDONLY) == EAGAIN;
}

static void overlay_checks(int builtin)
{
	int rc, h, s1, s2, x1, x2;

	if (mount("overlay", "/o", "overlay", MS_RDONLY, "lowerdir=/v/ovl:/v/ovl2")) {
		check("ovl_hidden_first", 0, "mount overlay on /o: %s", strerror(errno));
		return;
	}
	ovl_eagain = as_uid(10200, ovl_stock_eagain) == 1;
	if (setxattr("/m/o/Mod.apk", "user.smoke", "1", 1, 0) || setxattr("/m/o/repl.bin", "user.smoke", "1", 1, 0))
		say("NMSMOKE INFO setxattr user.smoke: %s", strerror(errno));
	rc = nm("block", "10123", NULL);
	rc |= add_public("/o/app/Mod/Mod.apk", "/m/o/Mod.apk") | add_public("/v/app/Mod/Mod.apk", "/m/o/Mod.apk");
	rc |= add_public("/v/app/Stock/Extra.apk", "/m/o/Mod.apk");
	rc |= nm("add", "/o/repl.bin", "/m/o/repl.bin") | nm("add", "/o/inj2.bin", "/m/o/inj.bin");
	rc |= nm("w", "/o/wo.bin", NULL) | nm("w", "/o/gone.bin", NULL) | nm("w", "/v/etc/gone.conf", NULL);
	rc |= nm("w", "/v/etc/b.conf", NULL) | nm("w", "/v/etc/wo", NULL);
	/* As `nomount ghost sync` does: without the open gate the ghost guard answers a warm name. */
	if (!builtin)
		nm("k", "g", "p+/o/inj2.bin");
	h = as_uid(HIDDEN_UID, ovl_hidden_child);
	s1 = as_uid(10200, ovl_served_bad);
	s2 = ovl_served_bad();
	check("ovl_hidden_first", !rc && h >= 0 && !(h & 1) && !s1 && !s2,
	      "rules rc %d, hidden %d, then an app %d, then root %d", rc, h, s1, s2);
	check("cached_ovl_hidden", h >= 0 && !(h & 2), "see the bad line above");
	check("cached_gone_hidden", h >= 0 && !(h & 4), "see the bad line above");
	check("cached_moddir_hidden", h >= 0 && !(h & 8), "see the bad line above");
	/* Served first, then hidden, then served. */
	h = as_uid(HIDDEN_UID, ovl_hidden_child);
	s1 = as_uid(10200, ovl_served_bad);
	check("ovl_served_after_hidden", !h && !s1, "hidden %d, app %d", h, s1);
	x1 = as_uid(HIDDEN_UID, xattr_public_differs);
	x2 = as_uid(10200, xattr_public_differs);
	check("xattr_public", !x1 && !x2, "answers unlike stock: hidden %d, app %d", x1, x2);
	inotify_public_check();
	nm("clear", NULL, NULL);
	if (!builtin)
		nm("k", "g", "p-");
	h = as_uid(10200, cleared_cached_bad);
	check("cached_after_clear", !h, "see the bad line above");
	nm("unblock", "10123", NULL);
	umount("/o");
}

/* setxattr() on a rule whose source shares the filesystem, while that is frozen and thawed:
 * a second write count under the VFS's own never gets past the freeze. */
static void setxattr_freeze_check(void)
{
	pid_t set, frz;
	time_t end;
	int fd, st, done = 0, i;

	mkdir("/m/frz", 0755);
	for (i = 0; i < 2; i++) {
		fd = open(i ? "/m/frz/src" : "/m/frz/victim", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
		if (fd >= 0)
			close(fd);
	}
	if (nm("add", "/m/frz/victim", "/m/frz/src")) {
		check("setxattr_freeze", 0, "nm add failed");
		return;
	}
	end = time(NULL) + 6;
	set = fork();
	if (!set) {
		for (i = 0; time(NULL) < end; i++)
			if (setxattr("/m/frz/victim", "user.t", i & 1 ? "1" : "2", 1, 0))
				_exit(255);
		_exit(i > 200 ? 200 : i);
	}
	frz = fork();
	if (!frz) {
		fd = open("/m", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		for (i = 0; time(NULL) < end; i++) {
			if (ioctl(fd, _IOWR('X', 119, int), 0))		/* FIFREEZE */
				_exit(255);
			ioctl(fd, _IOWR('X', 120, int), 0);		/* FITHAW */
			usleep(2000);
		}
		_exit(i > 200 ? 200 : i);
	}
	for (i = 0; i < 400 && done < 2; i++) {
		pid_t p = waitpid(-1, &st, WNOHANG);

		if (p == set || p == frz) {
			done++;
			if (!WIFEXITED(st) || WEXITSTATUS(st) == 255 || WEXITSTATUS(st) == 0)
				done = 10;
		} else {
			usleep(100000);
		}
	}
	check("setxattr_freeze", done == 2, done < 2 ? "hung after %d s" : "a child failed (%d s)", i / 10);
	if (done < 2) {
		say("NMSMOKE END pass=%d fail=%d xfail=%d xpass=%d", n_pass, n_fail, n_xfail, n_xpass);
		reboot(RB_POWER_OFF);
	}
	nm("del", "/m/frz/victim", NULL);
}

#define SMOKE_IOPRIO_WHO_USER	3
#define SMOKE_IOPRIO_BE4	(2 << 13 | 4) /* IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, 4) */

static long root_prio = -ESRCH, root_ioprio = -ESRCH; /* root's view of CONCEALED_UID */

static long sysret(long r)
{
	return r < 0 ? -errno : r;
}

/* A task of CONCEALED_UID's for the priority syscalls to find; returns once it runs as that uid. */
static pid_t sleeper_as(uid_t uid)
{
	pid_t pid;
	int p[2];
	char c;

	if (pipe(p))
		return -1;
	pid = fork();
	if (pid == 0) {
		close(p[0]);
		if (!setresgid(uid, uid, uid) && !setresuid(uid, uid, uid) && write(p[1], "s", 1) == 1)
			for (;;)
				pause();
		_exit(1);
	}
	close(p[1]);
	if (pid > 0 && read(p[0], &c, 1) != 1) {
		waitpid(pid, NULL, 0);
		pid = -1;
	}
	close(p[0]);
	return pid;
}

/* The four priority syscalls on uid, raw: each answer is the value or -errno. */
static void prio_answers(int uid, long *out)
{
	out[0] = sysret(syscall(SYS_getpriority, PRIO_USER, uid));
	out[1] = sysret(syscall(SYS_setpriority, PRIO_USER, uid, getpriority(PRIO_PROCESS, 0)));
	out[2] = sysret(syscall(SYS_ioprio_get, SMOKE_IOPRIO_WHO_USER, uid));
	out[3] = sysret(syscall(SYS_ioprio_set, SMOKE_IOPRIO_WHO_USER, uid, SMOKE_IOPRIO_BE4));
}

/* The uid sweep: a concealed uid that runs a task answers what one no task runs as does,
 * while root still finds the task. IOPRIO_CLASS_RT stays the kernel's and is not asked. */
/* An abstract socket name: its sockaddr and length, the name one byte past sun_path's NUL. */
static socklen_t abstract_addr(struct sockaddr_un *a, const char *name)
{
	size_t n = strlen(name);

	memset(a, 0, sizeof(*a));
	a->sun_family = AF_UNIX;
	memcpy(a->sun_path + 1, name, n);
	return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
}

static int abstract_listen(const char *name)
{
	struct sockaddr_un a;
	socklen_t len = abstract_addr(&a, name);
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (s >= 0 && (bind(s, (struct sockaddr *)&a, len) || listen(s, 4))) {
		close(s);
		s = -1;
	}
	return s;
}

static int abstract_connect(const char *name)
{
	struct sockaddr_un a;
	socklen_t len = abstract_addr(&a, name);
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), e;

	if (s < 0)
		return errno;
	e = connect(s, (struct sockaddr *)&a, len) ? errno : 0;
	close(s);
	return e;
}

/* The socket guard: a ghosted abstract name refuses this caller, its control still connects. */
static void abstract_sock_check(void)
{
	int g = abstract_connect("nmsmoke-ghost"), c = abstract_connect("nmsmoke-ctrl");

	say("%s abstract_sock_hidden ghost errno %d (want ECONNREFUSED), control errno %d (want 0)",
	    g == ECONNREFUSED && !c ? "ok" : "bad", g, c);
}

static void prio_conceal_check(void)
{
	static const char *const what[] = { "getpriority", "setpriority", "ioprio_get", "ioprio_set" };
	char got[256];
	long c[4], n[4];
	size_t o = 0;
	int i, bad = 0;

	prio_answers(CONCEALED_UID, c);
	prio_answers(IDLE_UID, n);
	for (i = 0; i < 4; i++) {
		bad += c[i] != -ESRCH || n[i] != -ESRCH;
		o += snprintf(got + o, sizeof(got) - o, " %s %ld/%ld", what[i], c[i], n[i]);
	}
	say("%s prio_conceal_hidden root sees uid %d: getpriority %ld, ioprio_get %ld; concealed/idle (stock -ESRCH):%s",
	    !bad && root_prio > 0 && root_ioprio >= 0 ? "ok" : "bad", CONCEALED_UID, root_prio, root_ioprio, got);
}

static void hidden_checks(int builtin)
{
	int p[2], st, fd, warm, i, sock_g = -1, sock_c = -1;
	pid_t pid, sleeper = -1;
	char res[8192];
	size_t got = 0;

	if (nm("block", "10123", NULL)) {
		check("hidden_block", 0, "nm block %d failed", HIDDEN_UID);
		return;
	}
	mkdir("/tmp/hn", 0);
	chmod("/tmp/hn", 01777);
	fd = open("/tmp/hn/lk", O_RDWR | O_CREAT | O_CLOEXEC, 0);
	if (fd >= 0) {
		fchmod(fd, 0666);
		close(fd);
	}
	nm("add", "/v/etc/shrink.conf", "/m/v/etc/shrink.conf");
	/* Cold: nothing served looks it up before the hidden child. Warm: a served open holds
	 * the engine's dentry while the child asks. */
	nm("add", "/v/etc/cold.conf", "/m/v/etc/cold.conf");
	nm("add", "/v/etc/warm.conf", "/m/v/etc/warm.conf");
	warm = open("/v/etc/warm.conf", O_RDONLY | O_CLOEXEC);
	if (warm < 0)
		say("NMSMOKE INFO served open of /v/etc/warm.conf: %s", strerror(errno));
	/* Whiteouts on a stock file and a stock directory. Served here, so absent, as a missing
	 * name; the hidden child is not served and sees both. */
	nm("w", "/v/etc/b.conf", NULL);
	nm("w", "/v/etc/wo", NULL);
	check("cached_wo_served", cached_open_check("cached_wo_served", "/v/etc/b.conf", "/v/etc/never-wo.conf"),
	      "errno above");
	if (!builtin) {
		/* What `nomount ghost sync` adds for every rule target. */
		nm("k", "g", "p+/v/etc/cold.conf");
		nm("k", "g", "p+/v/etc/warm.conf");
		mkdir("/tmp/g", 0755);
		fd = open("/tmp/g/x", O_WRONLY | O_CREAT | O_CLOEXEC, 0);
		if (fd >= 0) {
			fchmod(fd, 0666);
			if (write(fd, "ghost", 5) != 5)
				say("NMSMOKE INFO write /tmp/g/x: %s", strerror(errno));
			close(fd);
		}
		mkdir("/tmp/gl", 0755);
		if (symlink("/tmp/g/x", "/tmp/gl/lh") || symlink("/tmp/g/n", "/tmp/gl/ln"))
			say("NMSMOKE INFO symlink in /tmp/gl: %s", strerror(errno));
		fd = open("/tmp/g/src", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
		if (fd >= 0)
			close(fd);
		mkdir("/tmp/g/sd", 0755);
		mkdir("/tmp/p", 0755);
		if (mount("proc", "/tmp/p", "proc", 0, "hidepid=2"))
			say("NMSMOKE INFO mount /tmp/p: %s", strerror(errno));
		mkdir("/tmp/own", 0755);
		if (chown("/tmp/own", CONCEALED_UID, CONCEALED_UID))
			say("NMSMOKE INFO chown /tmp/own: %s", strerror(errno));
		mkdir("/tmp/q", 0700);
		fd = open("/tmp/q/y", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
		if (fd >= 0)
			close(fd);
		mkdir("/tmp/bm", 0755);
		for (i = 0; i < MI_BINDS; i++) {
			char b[32];

			snprintf(b, sizeof(b), "/tmp/bm/%d", i);
			fd = open(b, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
			if (fd >= 0)
				close(fd);
			if (mount("/tmp/g/x", b, NULL, MS_BIND, NULL)) {
				say("NMSMOKE INFO bind /tmp/g/x on %s: %s", b, strerror(errno));
				break;
			}
		}
		nm("k", "g", "p+/tmp/g/x");
		nm("k", "g", "p+/tmp/q/y");
		nm("k", "g", "p+/x/etc/fstab.stub");
		nm("k", "g", "c+10777");
		nm("k", "g", "p+@nmsmoke-ghost");
		sock_g = abstract_listen("nmsmoke-ghost");
		sock_c = abstract_listen("nmsmoke-ctrl");
		if (sock_g < 0 || sock_c < 0)
			say("NMSMOKE INFO abstract listen: ghost %d, control %d: %s", sock_g, sock_c,
			    strerror(errno));
		concealed_pid = sleeper = sleeper_as(CONCEALED_UID);
		other_pid = sleeper_as(OTHER_UID);
		root_prio = sysret(syscall(SYS_getpriority, PRIO_USER, CONCEALED_UID));
		root_ioprio = sysret(syscall(SYS_ioprio_get, SMOKE_IOPRIO_WHO_USER, CONCEALED_UID));
	}
	if (pipe(p) || (pid = fork()) < 0) {
		/* The missing rows fail the run; the sleeper must not outlive this or init waits on it. */
		say("NMSMOKE INFO hidden checker did not start: %s", strerror(errno));
		if (sleeper > 0) {
			kill(sleeper, SIGKILL);
			waitpid(sleeper, NULL, 0);
		}
		if (other_pid > 0) {
			kill(other_pid, SIGKILL);
			waitpid(other_pid, NULL, 0);
		}
		return;
	}
	if (pid == 0) {
		char buf[512];
		struct stat s;
		long n;
		int e, hits, avail = -1;
		/* Held from before the uid change: reaches the added inode with no lookup to hide it. */
		int xfd = open("/v/etc/injected.conf", O_RDONLY | O_CLOEXEC);

		close(p[0]);
		dup2(p[1], 1);
		if (!builtin)
			statmount_root_scan();
		if (setresgid(HIDDEN_UID, HIDDEN_UID, HIDDEN_UID) || setresuid(HIDDEN_UID, HIDDEN_UID, HIDDEN_UID)) {
			say("NMSMOKE FAIL hidden_setuid: %s", strerror(errno));
			_exit(1);
		}
		/* First, before anything here stats /v/etc (glibc's opendir does): the size a lock
		 * measures from must be this caller's, not the one a served stat left behind. */
		fd = open("/v/etc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (fd >= 0) {
			long long a = lock_size(fd), b;

			e = fstat(fd, &s) ? errno : 0;
			b = lock_size(fd);
			say("%s lock_dir_hidden lock before fstat %lld, st_size %lld, lock after %lld",
			    !e && a == (long long)s.st_size && b == a ? "ok" : "bad", a, (long long)s.st_size, b);
			close(fd);
		} else {
			say("bad lock_dir_hidden open /v/etc: %s", strerror(errno));
		}
		cached_open_check("cached_cold_hidden", "/v/etc/cold.conf", "/v/etc/never-cold.conf");
		cached_open_check("cached_warm_hidden", "/v/etc/warm.conf", "/v/etc/never-warm.conf");
		cached_open_same("cached_wo_hidden", "/v/etc/b.conf", "/v/etc/a.conf");
		cached_open_same("cached_wodir_hidden", "/v/etc/wo/d.conf", "/v/etc/a.conf");
		n = slurp("/v/etc/hosts", buf, sizeof(buf));
		say("%s hidden_stock_bytes read %ld bytes", same(buf, n, stock_hosts) ? "ok" : "bad", n);
		e = stat("/v/etc/hosts", &s) ? errno : 0;
		say("%s hidden_stat_stock size %lld errno %d", !e && s.st_size == (off_t)strlen(stock_hosts) ? "ok" : "bad",
		    e ? -1LL : (long long)s.st_size, e);
		n = count_entries("/v/etc", "injected.conf", &hits);
		e = stat("/v/etc/injected.conf", &s) ? errno : 0;
		say("%s hidden_no_injected %ld entries, listed %d times, stat errno %d",
		    hits == 0 && e == ENOENT ? "ok" : "bad", n, hits, e);
		{
			/* security.* skips the permission check, so with no guard SELinux answers with
			 * a label, and here (no LSM) the filesystem with ENODATA, as for a stock file. */
			char xb[256];
			int ei = getxattr("/v/etc/injected.conf", "security.selinux", xb, sizeof(xb)) < 0 ? errno : 0;
			int en = getxattr("/v/etc/never-made.conf", "security.selinux", xb, sizeof(xb)) < 0 ? errno : 0;
			int ef = xfd < 0 ? -1 : fgetxattr(xfd, "security.selinux", xb, sizeof(xb)) < 0 ? errno : 0;
			int es = getxattr("/v/etc/hosts", "security.selinux", xb, sizeof(xb)) < 0 ? errno : 0;

			say("%s xattr_hidden getxattr(security.selinux) errno: added %d, missing %d, added on an fd held "
			    "from before %d, stock %d", ei == ENOENT && en == ENOENT && ef == ENOENT && es != ENOENT ?
			    "ok" : "bad", ei, en, ef, es);
			if (xfd >= 0)
				close(xfd);
		}
		fd = open("/v/etc/hosts", O_RDONLY | O_CLOEXEC);
		if (fd >= 0 && ioctl(fd, FIONREAD, &avail))
			avail = -errno;
		if (fd >= 0)
			close(fd);
		fd = open("/v/etc/hosts", O_RDONLY | O_CLOEXEC);
		{
			/* Only read so far, so the page is the shared zero page until this write. */
			int *cow = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

			if (cow == MAP_FAILED || fd < 0) {
				say("bad fionread_cow_hidden setup: %s", strerror(errno));
			} else {
				int was = *(volatile int *)cow;

				e = ioctl(fd, FIONREAD, cow) ? errno : 0;
				say("%s fionread_cow_hidden errno %d, %d then %d, stock %zu",
				    !e && *(volatile int *)cow == (int)strlen(stock_hosts) ? "ok" : "bad", e, was,
				    *(volatile int *)cow, strlen(stock_hosts));
				munmap(cow, 4096);
			}
			if (fd >= 0)
				close(fd);
		}
		say("%s fionread_hidden %d, stock %zu", avail == (int)strlen(stock_hosts) ? "ok" : "bad", avail,
		    strlen(stock_hosts));
		fd = open("/v/etc/hosts", O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			/* A range one byte before the stock file's start: stock refuses it (EINVAL); measured
			 * from the module copy's size it is a valid range. And a query that conflicts with
			 * nothing comes back with the caller's own SEEK_END fields, as stock leaves them. */
			struct flock a = { .l_type = F_RDLCK, .l_whence = SEEK_END,
					   .l_start = -(off_t)strlen(stock_hosts) - 1, .l_len = 1 };
			struct flock b = { .l_type = F_RDLCK, .l_whence = SEEK_END, .l_start = -1, .l_len = 1 };
			long long q = -1;
			int ea = fcntl(fd, F_OFD_GETLK, &a) ? errno : 0;
			int eb = fcntl(fd, F_OFD_GETLK, &b) ? errno : 0;
			int bf = open("/v/etc/sub/big.bin", O_RDONLY | O_CLOEXEC);
			int eq = bf < 0 ? errno : ioctl(bf, FIOQSIZE, &q) ? errno : 0;

			say("%s lock_eof_hidden before-start errno %d (stock EINVAL); no-conflict errno %d type %d whence %d start %lld",
			    ea == EINVAL && !eb && b.l_type == F_UNLCK && b.l_whence == SEEK_END && b.l_start == -1 ? "ok" : "bad",
			    ea, eb, b.l_type, b.l_whence, (long long)b.l_start);
			say("%s fioqsize_hidden %lld errno %d, stat blocks*512 %lld",
			    !eq && !fstat(bf, &s) && q == (long long)s.st_blocks * 512 ? "ok" : "bad", q, eq,
			    (long long)s.st_blocks * 512);
			if (bf >= 0)
				close(bf);
			close(fd);
		}
		fd = open("/v/etc/shrink.conf", O_RDONLY | O_CLOEXEC);
		if (fd >= 0 && !fstat(fd, &s)) {
			/* Past the end stock measures from: EOVERFLOW. The module copy is smaller,
			 * so measured from it the same range fits. */
			struct flock o = { .l_type = F_RDLCK, .l_whence = SEEK_END,
					   .l_start = LLONG_MAX - s.st_size + 1, .l_len = 0 };

			e = fcntl(fd, F_OFD_GETLK, &o) ? errno : 0;
			say("%s lock_overflow_hidden st_size %lld, errno %d (stock EOVERFLOW)",
			    e == EOVERFLOW ? "ok" : "bad", (long long)s.st_size, e);
		} else {
			say("bad lock_overflow_hidden open: %s", strerror(errno));
		}
		if (fd >= 0)
			close(fd);
		fd = open("/v/etc/hosts", O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			/* Another core watching the int FIONREAD writes sees only what stock writes. */
			pthread_t r;
			int i, last = -1;

			spin_bad = (int)strlen(module_hosts);
			if (!pthread_create(&r, NULL, spin_reader, NULL)) {
				for (i = 0; i < 20000; i++) {
					spin_val = -1;
					if (ioctl(fd, FIONREAD, (int *)&spin_val))
						break;
					last = spin_val;
				}
				spin_stop = 1;
				pthread_join(r, NULL);
				say("%s fionread_spin_hidden %d calls, last %d, module size %s", i == 20000 &&
				    last == (int)strlen(stock_hosts) && !spin_seen ? "ok" : "bad", i, last,
				    spin_seen ? "seen" : "never seen");
			}
			close(fd);
		}
		hidden_pool_checks(builtin);
		if (!builtin) {
			prio_conceal_check();
			hidden_ghost_checks();
			abstract_sock_check();
		}
		_exit(0);
	}
	close(p[1]);
	for (;;) {
		ssize_t r = read(p[0], res + got, sizeof(res) - 1 - got);

		if (r <= 0)
			break;
		got += r;
	}
	res[got] = 0;
	close(p[0]);
	waitpid(pid, &st, 0);
	if (sleeper > 0) {
		kill(sleeper, SIGKILL);
		waitpid(sleeper, NULL, 0);
	}
	if (other_pid > 0) {
		kill(other_pid, SIGKILL);
		waitpid(other_pid, NULL, 0);
	}
	if (sock_g >= 0)
		close(sock_g);
	if (sock_c >= 0)
		close(sock_c);
	{
		const char *names[] = { "hidden_stock_bytes", "hidden_stat_stock", "hidden_no_injected", "xattr_hidden",
					"lock_eof_hidden", "fioqsize_hidden", "fionread_hidden", "fionread_cow_hidden",
					"lock_dir_hidden", "lock_overflow_hidden", "fionread_spin_hidden",
					"setlkw_pool_hidden", "cached_cold_hidden", "cached_warm_hidden",
					"cached_wo_hidden", "cached_wodir_hidden",
					builtin ? NULL : "fifo_pool_hidden",
					builtin ? NULL : "open_guard_quiet_hidden",
					builtin ? NULL : "ghost_errno_hidden",
					builtin ? NULL : "opath_owner_hidden",
					builtin ? NULL : "ghost_creat_hidden",
					builtin ? NULL : "owner_errno_hidden",
					builtin ? NULL : "ghost_unsearchable_hidden",
					builtin ? NULL : "ghost_rows_hidden",
					builtin ? NULL : "proc_pid_hidden",
					builtin ? NULL : "rename_onto_hidden",
					builtin ? NULL : "remove_slash_hidden",
					builtin ? NULL : "flood_hidden",
					builtin ? NULL : "mountinfo_hidden",
					builtin ? NULL : "statmount_hidden",
					builtin ? NULL : "prio_conceal_hidden",
					builtin ? NULL : "abstract_sock_hidden" };
		unsigned int i;

		for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
			char *line;

			if (!names[i])
				continue;
			line = strstr(res, names[i]);
			if (!line) {
				check(names[i], 0, "the hidden child did not report it (status %d): %s", st, res);
				continue;
			}
			{
				char *bol = line, *eol = strchr(line, '\n');

				while (bol > res && bol[-1] != '\n')
					bol--;
				if (eol)
					*eol = 0;
				check(names[i], !strncmp(bol, "ok ", 3), "%s", bol);
				if (eol)
					*eol = '\n';
			}
		}
	}
	if (!builtin) {
		struct stat s;

		nm("k", "g", "p-");
		nm("k", "g", "c-");
		check("open_guard_no_trunc", !stat("/tmp/g/x", &s) && s.st_size == 5,
		      "/tmp/g/x is %lld bytes after the hidden open(O_TRUNC), was 5", (long long)s.st_size);
	}
	/* Served again, now with the hidden child's stock dentry of b.conf in the dcache. */
	if (builtin)
		check("cached_wo_cross", cached_open_check("cached_wo_cross", "/v/etc/b.conf", "/v/etc/never-wo2.conf"),
		      "errno above");
	if (warm >= 0)
		close(warm);
	nm("del", "/v/etc/b.conf", NULL);
	nm("del", "/v/etc/wo", NULL);
	nm("del", "/v/etc/cold.conf", NULL);
	nm("del", "/v/etc/warm.conf", NULL);
	nm("del", "/v/etc/shrink.conf", NULL);
	check("hidden_unblock", nm("unblock", "10123", NULL) == 0, "nm unblock failed");
}

/* A listener on the kernel's uevent socket, opened before the module loads. */
static int uevent_open(void)
{
	struct sockaddr_nl a = { .nl_family = AF_NETLINK, .nl_groups = 1 };
	int s = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT);

	if (s >= 0 && bind(s, (struct sockaddr *)&a, sizeof(a))) {
		close(s);
		s = -1;
	}
	return s;
}

/* The load must not announce the module it hides. */
static void uevent_check(int s)
{
	char buf[4096];
	ssize_t n;
	int all = 0, ours = 0;

	if (s < 0) {
		check("uevent_quiet", 0, "no uevent socket: %s", strerror(errno));
		return;
	}
	while ((n = recv(s, buf, sizeof(buf) - 1, 0)) > 0) {
		buf[n] = 0;
		all++;
		/* The header only: "add@/module/nomount", or "add@/nomount" once the
		 * module has unlinked its kobject from /sys/module. */
		if (strstr(buf, "/nomount"))
			ours++;
	}
	check("uevent_quiet", !ours, "%d uevent(s) since the load, %d naming the module", all, ours);
	close(s);
}

/* Lines in path, and how many start with (bol) or contain needle; -errno if it cannot be read. */
static long count_lines(const char *path, const char *needle, int bol, long *hits)
{
	FILE *f = fopen(path, "re");
	size_t cap = 0, len = strlen(needle);
	char *l = NULL;
	long n = 0;

	*hits = 0;
	if (!f)
		return -errno;
	while (getline(&l, &cap, f) >= 0) {
		n++;
		if (bol ? !strncmp(l, needle, len) : strstr(l, needle) != NULL)
			(*hits)++;
	}
	if (ferror(f))
		n = -EIO;
	free(l);
	fclose(f);
	return n;
}

/* The loader's default hide=1: none of the three places that list a module names it. */
static void module_hidden_check(int loaded)
{
	struct stat s;
	long ml, mh, kl, kh;
	int sn, sh, se;

	ml = count_lines("/proc/modules", "nomount ", 1, &mh);
	sn = count_entries("/sys/module", "nomount", &sh);
	se = stat("/sys/module/nomount", &s) ? errno : 0;
	kl = count_lines("/proc/kallsyms", "[nomount]", 0, &kh);
	check("module_hidden", loaded && ml >= 0 && !mh && sn > 0 && !sh && se == ENOENT && kl > 0 && !kh,
	      "loaded %d; /proc/modules %ld lines, %ld nomount; /sys/module %d entries, nomount %d, stat errno %d; "
	      "/proc/kallsyms %ld lines, %ld [nomount]", loaded, ml, mh, sn, sh, se, kl, kh);
}

/* hide=0 for a bl boot: its lines go through nm_say, which a hidden load keeps quiet. */
static void module_listed_check(int loaded)
{
	long ml, mh;

	ml = count_lines("/proc/modules", "nomount ", 1, &mh);
	check("module_listed", loaded && ml >= 0 && mh == 1, "loaded %d; /proc/modules %ld lines, %ld nomount",
	      loaded, ml, mh);
}

static int load_module(void)
{
	char *argv[6] = { "/bin/loader", "/nomount.ko" };
	int n = 2;
	char out[4096], *l, *save = NULL;
	int rc;

	if (maps_rw[0])
		argv[n++] = maps_rw;
	if (bl_mode[0]) {
		argv[n++] = bl_mode;
		if (!bl_hidden)
			argv[n++] = "hide=0";
	}
	argv[n] = NULL;
	rc = run(argv, out, sizeof(out));
	for (l = strtok_r(out, "\n", &save); l; l = strtok_r(NULL, "\n", &save))
		say("NMSMOKE INFO loader: %s", l);
	return rc;
}

static unsigned long dup_ino;
static const char *dup_at;
static int dup_hits;

static int dup_walk(const char *path, const struct stat *st, int flag, struct FTW *f)
{
	(void)flag;
	(void)f;
	if (st->st_ino == dup_ino && strcmp(path, dup_at))
		dup_hits++;
	return 0;
}

/* A made folder's number: just above its only stock neighbour, and nobody else's. */
static void dir_number_check(void)
{
	struct stat one = {0}, two = {0};
	int rc = nm("add", "/v/fw/two/x", "/m/v/inner.txt");

	rc |= stat("/v/fw/one", &one) | stat("/v/fw/two", &two);
	dup_ino = two.st_ino;
	dup_at = "/v/fw/two";
	rc |= nftw("/v", dup_walk, 16, FTW_PHYS | FTW_MOUNT);
	check("dir_number", !rc && two.st_ino > one.st_ino && two.st_ino <= one.st_ino + 64 && !dup_hits,
	      "rc %d, made %lu beside %lu, %d others have it", rc, (unsigned long)two.st_ino,
	      (unsigned long)one.st_ino, dup_hits);
	nm("del", "/v/fw/two/x", NULL);
}

static struct { unsigned long ino; char at[64]; } seen_ino[1024];
static int seen_n, seen_dup;

static int twice_walk(const char *path, const struct stat *st, int flag, struct FTW *f)
{
	int i;

	(void)flag;
	(void)f;
	for (i = 0; i < seen_n; i++)
		if (seen_ino[i].ino == st->st_ino) {
			if (!seen_dup++)
				say("NMSMOKE INFO %s and %s are both %lu", seen_ino[i].at, path, (unsigned long)st->st_ino);
			return 0;
		}
	if (seen_n < (int)(sizeof(seen_ino) / sizeof(seen_ino[0]))) {
		seen_ino[seen_n].ino = st->st_ino;
		snprintf(seen_ino[seen_n++].at, sizeof(seen_ino[0].at), "%s", path);
	}
	return 0;
}

/* Files added to an empty folder are numbered above the partition, folders beside their
 * neighbour: never the same number. last/stock has the highest one, so both start there. */
static void numbers_apart_check(void)
{
	struct stat file, dir;
	char p[64];
	int i, rc = 0, near;

	for (i = 0; i < 6; i++) {
		snprintf(p, sizeof(p), "/x/void/f%d", i);
		rc |= nm("add", p, "/m/v/inner.txt");
	}
	for (i = 0; i < 24; i++) {
		snprintf(p, sizeof(p), "/x/last/d%d/x", i);
		rc |= nm("add", p, "/m/v/inner.txt");
	}
	rc |= nftw("/x", twice_walk, 16, FTW_PHYS | FTW_MOUNT);
	/* The folders' numbers must run past the first file's, or nothing was put to the test. */
	near = !stat("/x/void/f0", &file) && !stat("/x/last/d23", &dir) && dir.st_ino > file.st_ino;
	check("numbers_apart", !rc && near && seen_n > 54 && seen_n < 1024 && !seen_dup,
	      "rc %d, near %d, %d names, %d share a number", rc, near, seen_n, seen_dup);
	for (i = 0; i < 30; i++) {
		snprintf(p, sizeof(p), i < 6 ? "/x/void/f%d" : "/x/last/d%d/x", i < 6 ? i : i - 6);
		nm("del", p, NULL);
	}
}

static int put_file(const char *path, const char *text)
{
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
	ssize_t n = fd < 0 ? -1 : write(fd, text, strlen(text));

	if (fd >= 0)
		close(fd);
	return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* An app's own files on a writable filesystem, served by rule and then updated or removed. */
static void app_file_checks(void)
{
	static const char *const dirs[] = { "/w/del", "/w/over", "/w/keep" };
	char dev[64], p[64], buf[64];
	int rc, e_link, e_move;
	size_t i;
	long got;

	mkdir("/w", 0755);
	rc = loop_attach("/writable.ext4", "/dev/loop%d", dev, sizeof(dev), 1);
	if (!rc && mount(dev, "/w", "ext4", 0, NULL))
		rc = -errno;
	mkdir("/w/tmp", 0755);
	for (i = 0; i < 3 && !rc; i++) {
		mkdir(dirs[i], 0755);
		snprintf(p, sizeof(p), "%s/base.apk", dirs[i]);
		rc = put_file(p, "stock\n");
		rc |= nm("add", p, "/m/v/etc/warm.conf");
		got = slurp(p, buf, sizeof(buf));
		if (!same(buf, got, "warm\n"))
			rc = -EIO;
	}
	check("app_file_served", rc == 0, "rc %d", rc);
	if (rc)
		return;

	/* As installd does it: the folder is renamed, then emptied. */
	rc = rename("/w/del", "/w/del2");
	rc |= unlink("/w/del2/base.apk");
	rc |= rmdir("/w/del2");
	check("app_file_deleted", !rc, "%s", strerror(errno));

	rc = put_file("/w/tmp/new.apk", "update\n");
	rc |= rename("/w/tmp/new.apk", "/w/over/base.apk");
	check("app_file_replaced", !rc, "%s", strerror(errno));

	e_link = link("/w/keep/base.apk", "/w/tmp/link.apk") ? errno : 0;
	e_move = rename("/w/keep/base.apk", "/w/keep/moved.apk") ? errno : 0;
	check("app_file_no_link", e_link == EMLINK && e_move == EXDEV, "link: %s, move: %s", strerror(e_link),
	      strerror(e_move));

	/* A mount on a served file outlives a move onto it. */
	rc = mount("/m/v/etc/cold.conf", "/w/keep/base.apk", NULL, MS_BIND, NULL) | put_file("/w/tmp/x", "x\n");
	e_move = rename("/w/tmp/x", "/w/keep/base.apk") ? errno : 0;
	rc |= umount("/w/keep/base.apk");
	check("app_file_mounted", !rc && e_move == EBUSY, "rc %d, move: %s", rc, strerror(e_move));

	/* So does one inside an added folder. */
	mkdir("/w/tmp/dir", 0755);
	rc = nm("add", "/w/keep/made/f", "/m/v/etc/warm.conf");
	rc |= mount("/m/v/etc/cold.conf", "/w/keep/made/f", NULL, MS_BIND, NULL);
	e_link = g_rename_onto("/w/tmp/dir", "/w/keep/made", 1 /* RENAME_NOREPLACE */) ? errno : 0;
	e_move = rename("/w/tmp/dir", "/w/keep/made") ? errno : 0;
	rc |= umount("/w/keep/made/f");
	check("app_folder_mounted", !rc && e_link && e_move, "rc %d, no-replace: %s, move: %s", rc, strerror(e_link),
	      strerror(e_move));

	nm("clear", NULL, NULL);
	sync();
	/* A served file that was read holds its filesystem until it leaves the cache. */
	put_file("/proc/sys/vm/drop_caches", "2");
	rc = umount("/w");
	if (!rc)
		rc = mount(dev, "/w", "ext4", 0, NULL);
	got = slurp("/w/over/base.apk", buf, sizeof(buf));
	check("app_file_on_disk", !rc && same(buf, got, "update\n") && access("/w/del2", F_OK) &&
	      access("/w/del", F_OK), "%s, read %ld", rc ? strerror(errno) : "mounted", got);
	got = slurp("/w/keep/base.apk", buf, sizeof(buf));
	check("app_file_kept", same(buf, got, "stock\n"), "read %ld", got);
	umount("/w");
}

#define CERT "/apex/crypt/etc/c8750f0d.0"

static int cert_open_errno(void) { return open(CERT, O_RDONLY | O_CLOEXEC) < 0 ? errno : 0; }

/* A new name in a folder of an APEX: one image, mounted at name@version and bound at name.
 * apexd unmounts it with the rule still live. */
static void apex_checks(void)
{
	char *add[] = { "/bin/nm", "rule", "add", "--uid-range", "all", "--uid-excluded", "10123", CERT,
			"/m/v/etc/warm.conf", NULL };
	char *list[] = { "/bin/nm", "l", NULL };
	char buf[64], out[2048];
	int rc, n, hits, hits_at, hidden, other;
	long got;

	mkdir("/apex", 0755);
	mkdir("/apex/crypt@1", 0755);
	mkdir("/apex/crypt", 0755);
	rc = mount_victim("/victim.ext4", "ext4", "/apex/crypt@1");
	if (!rc && mount("/apex/crypt@1", "/apex/crypt", NULL, MS_BIND, NULL))
		rc = -errno;
	n = count_entries("/apex/crypt/etc", "c8750f0d.0", &hits);
	rc |= run(add, out, sizeof(out));
	got = slurp(CERT, buf, sizeof(buf));
	n = count_entries("/apex/crypt/etc", "c8750f0d.0", &hits) - n;
	count_entries("/apex/crypt@1/etc", "c8750f0d.0", &hits_at);
	other = as_uid(10124, cert_open_errno);
	hidden = as_uid(10123, cert_open_errno);
	check("apex_file_added", !rc && same(buf, got, "warm\n") && n == 1 && hits == 1 && hits_at == 1 && !other &&
	      hidden == ENOENT, "rc %d, read %ld, %d more, listed %d and %d, app %d, excluded app %d", rc, got, n,
	      hits, hits_at, other, hidden);

	/* A served file that was read holds its filesystem until it leaves the cache. */
	put_file("/proc/sys/vm/drop_caches", "2");
	rc = umount("/apex/crypt") ? errno : 0;
	if (!rc)
		rc = umount("/apex/crypt@1") ? errno : 0;
	n = run(list, out, sizeof(out));
	check("apex_unmounted", !rc && !n && !strstr(out, "c8750f0d.0"), "%s, nm l rc %d: %s", strerror(rc), n, out);
}

int main(void)
{
	int con, builtin;
	char ver[256], buf[512], uts[256];
	char *vargv[] = { "/bin/nm", "v", NULL };
	long got;
	int rc, hits, n;

	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	/* GKI appends console=ttynull to the command line, which takes /dev/console. */
	con = open("/dev/ttyAMA0", O_WRONLY | O_NOCTTY | O_CLOEXEC);
	if (con < 0)
		con = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	if (con >= 0) {
		dup2(con, 1);
		dup2(con, 2);
	}
	cmdline();
	builtin = strcmp(mode, "lkm") != 0;
	got = slurp("/proc/sys/kernel/osrelease", uts, sizeof(uts));
	if (got > 0 && uts[got - 1] == '\n')
		uts[got - 1] = 0;
	say("NMSMOKE BEGIN mode=%s kernel=%s xfail=%s", mode, got > 0 ? uts : "?", xfails[0] ? xfails : "-");

	mkdir("/tmp", 0755);
	if (!builtin) {
		int ue = uevent_open();

		rc = load_module();
		check("module_loaded", rc == 0, "ko-loader exited %d", rc);
		if (bl_mode[0] && !bl_hidden) {
			if (ue >= 0)
				close(ue);
			module_listed_check(rc == 0);
		} else {
			uevent_check(ue);
			module_hidden_check(rc == 0);
		}
	}
	rc = run(vargv, ver, sizeof(ver));
	check("engine_answers", rc == 0 && atoi(ver) >= 36, "nm v rc %d: %s", rc, ver);
	if (rc != 0)
		goto out;
	say("NMSMOKE INFO engine %s", strtok(ver, "\n"));

	if (mount_module_tree()) {
		check("module_tree_mounted", 0, "see the INFO line above");
		goto out;
	}
	if (mount_victim("/victim.erofs", "erofs", "/v") || mount_victim("/victim.ext4", "ext4", "/x")) {
		check("victims_mounted", 0, "see the INFO line above");
		goto out;
	}
	n = count_entries("/v/etc", "injected.conf", &hits);
	victim_checks("/v", "erofs", n);
	victim_checks("/x", "ext4", count_entries("/x/etc", "injected.conf", &hits));
	seek_end_check("/v/etc", "seek_end_erofs");
	list_shape_checks();
	dir_number_check();
	numbers_apart_check();
	inotify_added_check();
	hidden_checks(builtin);
	if (!builtin)
		map_files_check();
	ovl_maps_check();

	rc = nm("del", "/v/etc/hosts", NULL);
	got = slurp("/v/etc/hosts", buf, sizeof(buf));
	check("del_restores", rc == 0 && same(buf, got, stock_hosts), "nm del rc %d, read %ld bytes", rc, got);
	rc = nm("clear", NULL, NULL);
	count_entries("/v/etc", "injected.conf", &hits);
	check("clear_restores_listing", rc == 0 && hits == 0, "nm clear rc %d, injected.conf listed %d times", rc,
	      hits);
	overlay_checks(builtin);
	app_file_checks();
	apex_checks();
	setxattr_freeze_check();
out:
	say("NMSMOKE END pass=%d fail=%d xfail=%d xpass=%d", n_pass, n_fail, n_xfail, n_xpass);
	sync();
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}
