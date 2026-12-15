#ifndef NM_MAPS_LINE_H
#define NM_MAPS_LINE_H

/* One /proc/<pid>/maps line for a file mapping, as show_map_vma() leaves it:
 *
 *   "%lx-%lx %c%c%c%c %08llx %02x:%02x %lu " from show_vma_header_prefix(), spaces up to
 *   @width (its seq_setwidth()), one more space from seq_pad(), then the path and "\n".
 *
 * nm_maps_line_fix() swaps the dev and ino fields when the line holds exactly the values the
 * kernel printed, and keeps the path in its column. Only memcmp/memmove/memcpy, so
 * tests/maps-line-check.c runs this same code. The includer provides size_t and those three. */

static inline size_t nm_ml_fmt(char *p, unsigned long long v, unsigned int base, size_t minw)
{
	char t[24];
	size_t n = 0, i;

	do {
		t[n++] = "0123456789abcdef"[v % base];
		v /= base;
	} while (v);
	while (n < minw)
		t[n++] = '0';
	for (i = 0; i < n; i++)
		p[i] = t[n - 1 - i];
	return n;
}

/* "%02x:%02x %lu " */
static inline size_t nm_ml_devino(char *p, unsigned int maj, unsigned int min, unsigned long ino)
{
	size_t n = nm_ml_fmt(p, maj, 16, 2);

	p[n++] = ':';
	n += nm_ml_fmt(p + n, min, 16, 2);
	p[n++] = ' ';
	n += nm_ml_fmt(p + n, ino, 10, 1);
	p[n++] = ' ';
	return n;
}

/* Returns the line's new length, or -1 with the line untouched. */
static inline long nm_maps_line_fix(char *line, size_t len, size_t cap, size_t width,
				    unsigned int was_maj, unsigned int was_min,
				    unsigned long was_ino, unsigned int maj, unsigned int min,
				    unsigned long ino)
{
	char was[48], now[48];
	size_t i, sp = 0, at, wn, nn, end, pad, rest, nend, npad, nlen;

	/* dev follows the third space: after the range, the perms and the offset. */
	for (i = 0; i < len && sp < 3; i++)
		if (line[i] == ' ')
			sp++;
	if (sp < 3)
		return -1;
	at = i;
	wn = nm_ml_devino(was, was_maj, was_min, was_ino);
	if (at + wn > len || memcmp(line + at, was, wn))
		return -1;
	end = at + wn;
	pad = end < width ? width : end;
	for (i = end; i < pad; i++)
		if (i >= len || line[i] != ' ')
			return -1;
	if (pad >= len || line[pad] != ' ')
		return -1;
	rest = pad + 1;

	nn = nm_ml_devino(now, maj, min, ino);
	nend = at + nn;
	npad = nend < width ? width : nend;
	nlen = npad + 1 + (len - rest);
	if (nlen > cap)
		return -1;
	memmove(line + npad + 1, line + rest, len - rest);
	memcpy(line + at, now, nn);
	for (i = nend; i < npad; i++)
		line[i] = ' ';
	line[npad] = ' ';
	return (long)nlen;
}

#endif
