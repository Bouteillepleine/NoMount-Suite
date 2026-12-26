/* lkm/nm_maps_line.h against lines as show_map_vma() prints them. The first is a real one:
 * an injected file under the /product/lib64 overlay on an OP13R (6.1.141), where the maps
 * guard was off and the line carried the overlay's 00:3f instead of the partition's fe:1b. */
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "../lkm/nm_maps_line.h"

#define W 72 /* 25 + sizeof(void *) * 6 - 1 on 64-bit */

static int fails, passes;

static void check(const char *what, int ok)
{
	printf("  %s  %s\n", ok ? "ok  " : "FAIL", what);
	if (ok)
		passes++;
	else
		fails++;
}

/* The line the kernel would print, the same way: prefix, pad to W, a space, the path. */
static size_t mk(char *b, const char *prefix, const char *path)
{
	size_t n = strlen(prefix);

	memcpy(b, prefix, n);
	while (n < W)
		b[n++] = ' ';
	b[n++] = ' ';
	memcpy(b + n, path, strlen(path));
	return n + strlen(path);
}

int main(void)
{
	static const char seen[] =
		"5a7ae60000-5a7ae6a000 r--p 00000000 00:3f 23262                          "
		"/product/lib64/nmh_maps_probe\n";
	char b[512], e[512];
	size_t n, m;
	long r;

	n = mk(b, "5a7ae60000-5a7ae6a000 r--p 00000000 00:3f 23262 ", "/product/lib64/nmh_maps_probe\n");
	check("the model prints the device's own line", n == sizeof(seen) - 1 && !memcmp(b, seen, n));

	r = nm_maps_line_fix(b, n, sizeof(b), W, 0x0, 0x3f, 23262, 0xfe, 0x1b, 23262);
	m = mk(e, "5a7ae60000-5a7ae6a000 r--p 00000000 fe:1b 23262 ", "/product/lib64/nmh_maps_probe\n");
	check("dev swapped, path in its column", r == (long)m && !memcmp(b, e, m));

	n = mk(b, "7f00-7f01 r-xp 0000c000 00:3f 23262 ", "/x/a.so\n");
	r = nm_maps_line_fix(b, n, sizeof(b), W, 0x0, 0x3f, 23262, 0xfe, 0x1b, 1234567890UL);
	m = mk(e, "7f00-7f01 r-xp 0000c000 fe:1b 1234567890 ", "/x/a.so\n");
	check("a longer ino takes padding, not the path's column", r == (long)m && !memcmp(b, e, m));

	n = mk(b, "7f00-7f01 r--s 00000000 103:05 9 ", "/x/b.apk\n");
	r = nm_maps_line_fix(b, n, sizeof(b), W, 0x103, 0x5, 9, 0x7, 0x30, 18);
	m = mk(e, "7f00-7f01 r--s 00000000 07:30 18 ", "/x/b.apk\n");
	check("a three-digit major in and out", r == (long)m && !memcmp(b, e, m));

	/* Past the width there is no padding, one space only. */
	n = mk(b, "ffffffffff600000-ffffffffff601000 r--p 00000000 00:3f 18446744073709551615 ", "/x/c\n");
	r = nm_maps_line_fix(b, n, sizeof(b), W, 0x0, 0x3f, 18446744073709551615UL, 0xfe, 0x1b, 7);
	m = mk(e, "ffffffffff600000-ffffffffff601000 r--p 00000000 fe:1b 7 ", "/x/c\n");
	check("a prefix past the width shrinks back into it", r == (long)m && !memcmp(b, e, m));

	n = mk(b, "7f00-7f01 r--p 00000000 fe:1b 7 ", "/x/d\n");
	memcpy(e, b, n);
	r = nm_maps_line_fix(b, n, sizeof(b), W, 0x0, 0x3f, 7, 0xfe, 0x1c, 7);
	check("another dev than the kernel's is left alone", r == -1 && !memcmp(b, e, n));
	r = nm_maps_line_fix(b, n, sizeof(b), W, 0xfe, 0x1b, 8, 0xfe, 0x1c, 7);
	check("another ino than the kernel's is left alone", r == -1 && !memcmp(b, e, n));
	r = nm_maps_line_fix(b, n, n, W, 0xfe, 0x1b, 7, 0xfe, 0x1c, 1234567890123UL);
	check("growth inside the padding needs no room", r == (long)n);

	n = mk(b, "ffffffffff600000-ffffffffff601000 r--p 00000000 fe:1b 7 ", "/x/c\n");
	memcpy(e, b, n);
	r = nm_maps_line_fix(b, n, n, W, 0xfe, 0x1b, 7, 0xfe, 0x1b, 18446744073709551615UL);
	check("growth past the buffer: unchanged", r == -1 && !memcmp(b, e, n));

	n = mk(b, "7f00-7f01 r--p 00000000 fe:1b 7 ", "/x/d\n");
	b[W] = 'x';
	memcpy(e, b, n);
	r = nm_maps_line_fix(b, n, sizeof(b), W, 0xfe, 0x1b, 7, 0, 0x3f, 7);
	check("a line without seq_pad's shape is left alone", r == -1 && !memcmp(b, e, n));
	r = nm_maps_line_fix(b, 20, sizeof(b), W, 0xfe, 0x1b, 7, 0, 0x3f, 7);
	check("a cut line is left alone", r == -1 && !memcmp(b, e, n));

	printf("%d passed, %d failed\n", passes, fails);
	return fails != 0;
}
