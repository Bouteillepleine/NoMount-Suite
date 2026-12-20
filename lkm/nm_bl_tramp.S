/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>

	.text

/* Kernel call sites are patched to `bl nm_bl_thunks + 8 * slot`. A direct branch, so no
 * kCFI check and no BTI landing pad is needed here. */
	.align	3
SYM_CODE_START(nm_bl_thunks)
	.irp	n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
	mov	x17, #\n
	b	nm_bl_tramp
	.endr
SYM_CODE_END(nm_bl_thunks)

/* A patched function entry branches to nm_bl_ethunks + 16 * slot. Word 0 is patched to
 * autiasp/autibsp when the function starts with paciasp/pacibsp, else stays a nop. */
	.align	4
SYM_CODE_START(nm_bl_ethunks)
	.irp	n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
	nop
	mov	x17, #\n
	b	nm_bl_tramp
	nop
	.endr
SYM_CODE_END(nm_bl_ethunks)

/* rd->orig of an entry-patched function: bti c for the trampoline's br, then words 1-4
 * are patched to the re-sign (or nop), the moved instruction and `b` back past it, or for
 * a moved conditional branch its inverse over a `b` to its target, then the `b` back. */
	.align	5
SYM_CODE_START(nm_bl_stubs)
	.rept	32
	hint	#34
	.rept	7
	nop
	.endr
	.endr
SYM_CODE_END(nm_bl_stubs)

/* x0-x8 and x30 belong to the patched caller. nm_bl_decide() picks the wrapper or the
 * original; both are entered with the caller's registers and return straight to it. */
SYM_CODE_START(nm_bl_tramp)
	stp	x29, x30, [sp, #-96]!
	mov	x29, sp
	stp	x0, x1, [sp, #16]
	stp	x2, x3, [sp, #32]
	stp	x4, x5, [sp, #48]
	stp	x6, x7, [sp, #64]
	str	x8, [sp, #80]
	mov	w0, w17
	add	x1, sp, #16
	bl	nm_bl_decide
	mov	x16, x0
	ldp	x0, x1, [sp, #16]
	ldp	x2, x3, [sp, #32]
	ldp	x4, x5, [sp, #48]
	ldp	x6, x7, [sp, #64]
	ldr	x8, [sp, #80]
	ldp	x29, x30, [sp], #96
	br	x16
SYM_CODE_END(nm_bl_tramp)
