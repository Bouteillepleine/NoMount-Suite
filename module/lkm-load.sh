#!/system/bin/sh

: "${NM_LKM_NM:=}"
: "${NM_LKM_DEVICE_KO:=/data/adb/nomount/nomount.ko}"
: "${NM_LKM_BL_SWITCH:=/data/adb/nomount/lkm-bl}"
: "${NM_LKM_KALLSYMS:=/proc/kallsyms}"
: "${NM_LKM_KPTR:=/proc/sys/kernel/kptr_restrict}"
: "${NM_LKM_SYSMOD:=/sys/module/nomount}"
: "${NM_LKM_STATE:=/data/adb/nomount}"
: "${NM_LKM_BOOT_ID:=/proc/sys/kernel/random/boot_id}"
NM_LKM_SOURCE=
NM_LKM_NOMATCH=

nm_lkm_probe() {
	[ -x "$NM_LKM_NM" ] || return 1
	[ -n "$("$NM_LKM_NM" v 2>/dev/null | tr -dc '0-9')" ]
}

# Where a responding engine runs: module, builtin, or unknown. $1 is the versionCode of the
# Suite that booted this kernel, empty for none: v1.3.219 is the first to stamp .lkm.boot.
# A built-in engine shows nothing in /sys/module, so the stamp is the only sure signal.
nm_lkm_engine_source() {
	_sb=$(cat "$NM_LKM_BOOT_ID" 2>/dev/null)
	if [ -n "$_sb" ] && { [ "$(cat "$NM_LKM_STATE/.lkm.boot" 2>/dev/null)" = "$_sb" ] ||
		[ "$(sed -n 1p "$NM_LKM_STATE/lkm-guards" 2>/dev/null)" = "$_sb" ]; }; then
		echo module
	elif [ -z "$_sb" ]; then
		echo unknown
	else
		case "${1:-}" in
			'') echo builtin ;;
			*[!0-9]*) echo unknown ;;
			*) if [ "$1" -ge 103219 ]; then echo builtin; else echo unknown; fi ;;
		esac
	fi
	unset _sb
}

nm_lkm_kver() { uname -r | cut -d. -f1,2; }
nm_lkm_akver() { uname -r | grep -oE 'android[0-9]+' | head -1; }
# The KMI generation: the 5 of 6.18.21-android17-5-g...
nm_lkm_gen() { uname -r | sed -n 's/^.*android[0-9]*-\([0-9]\{1,2\}\)\(-.*\)\{0,1\}$/\1/p'; }
# 6.18 changed the register `current` lives in between generations 5 and 6, so its modules
# ship per generation. The other KMIs' modules load on every generation.
nm_lkm_kmi() {
	_ka=$(nm_lkm_akver); [ -n "$_ka" ] || return 1
	_kv=$(nm_lkm_kver); _kg=""
	[ "$_kv" = 6.18 ] && _kg=$(nm_lkm_gen)
	echo "$_ka-$_kv${_kg:+-$_kg}"
}

# A 6.18 module of another generation panics the kernel, and no loader checks it. One built
# for this exact kernel needs no stamp.
nm_lkm_gen_ok() {
	[ "$(nm_lkm_kver)" = 6.18 ] || return 0
	# Unanchored: the first .modinfo entry has no NUL before it.
	_gi=$(tr -c ' -~' '\n' < "$1" 2>/dev/null | grep -E '(vermagic|nomount_gen)=')
	[ "$(printf '%s\n' "$_gi" | sed -n 's/.*vermagic=\([^ ]*\).*/\1/p' | head -n 1)" = "$(uname -r)" ] && return 0
	_gm=$(printf '%s\n' "$_gi" | sed -n 's/.*nomount_gen=\([0-9][0-9]*\)$/\1/p' | head -n 1)
	_gk=$(nm_lkm_gen)
	[ -n "$_gm" ] && [ "$_gm" = "$_gk" ] && return 0
	$NM_LKM_SAY "    not loading it: built for KMI generation ${_gm:-unknown}, this kernel is ${_gk:-unknown}"
	return 1
}

# ko-loader resolves the module's imports out of kallsyms. With kptr_restrict hiding the
# addresses every one reads as 0, and the module's init calls through a null pointer.
# ko-loader lowers kptr_restrict for its own read, so this one does too: 1 shows them to
# root only, 0 shows every reader and is the fallback where 1 still reads zeros.
nm_lkm_kallsyms_ok() {
	_kr=$(cat "$NM_LKM_KPTR" 2>/dev/null)
	for _kw in 1 0; do
		case "$_kr" in 1|2) echo "$_kw" > "$NM_LKM_KPTR" 2>/dev/null ;; esac
		_ka=$(head -n 1 "$NM_LKM_KALLSYMS" 2>/dev/null | cut -d' ' -f1)
		case "$_ka" in ''|*[!0]*) break ;; esac
	done
	case "$_kr" in 1|2) echo "$_kr" > "$NM_LKM_KPTR" 2>/dev/null ;; esac
	case "$_ka" in ''|*[!0]*) [ -n "$_ka" ] ;; *) return 1 ;; esac
}

# The kernel release a module file was built for.
nm_lkm_release() { tr -c ' -~' '\n' 2>/dev/null < "$1" | sed -n 's/.*vermagic=\([^ ]*\).*/\1/p' | head -n 1; }

# A nomount built into the kernel holds /sys/module/nomount with no initstate, unlike a loaded
# one, and the kernel refuses any module of that name. Ask only when ours does not answer.
nm_lkm_builtin() { [ -d "$NM_LKM_SYSMOD" ] && [ ! -e "$NM_LKM_SYSMOD/initstate" ]; }

# Whether the zip's set in $1, or the copy kept from it, has a module for this kernel; if not,
# NM_LKM_NOMATCH says why.
nm_lkm_match() {
	NM_LKM_NOMATCH=
	_mk=$(nm_lkm_kmi); _mx="nomount-$_mk.ko"; _mv=$(nm_lkm_kver)
	[ -f "$1/$_mx" ] && return 0
	ls "$1"/nomount-*-"$_mv".ko >/dev/null 2>&1 && return 0
	_mk=${_mk:+kmi=$_mk}
	[ -f "$NM_LKM_DEVICE_KO" ] && grep -qsxF "${_mk:-kver=$(uname -r)}" "$NM_LKM_DEVICE_KO.bundled" && return 0
	if grep -qsxF -- "$_mx" "$1/.pruned" || grep -qsF -- "-$_mv.ko" "$1/.pruned"; then
		NM_LKM_NOMATCH=pruned
	elif ls "$1"/nomount-*-"$_mv"-[0-9]*.ko >/dev/null 2>&1 || grep -qsF -- "-$_mv-" "$1/.pruned"; then
		NM_LKM_NOMATCH=generation
	else
		NM_LKM_NOMATCH=1
	fi
	return 1
}

# Whether a boot of this kernel has a module to try, without loading one: the zip's, or a kept
# copy built for the same x.y.
nm_lkm_fits() {
	if nm_lkm_builtin; then NM_LKM_NOMATCH=builtin; return 1; fi
	nm_lkm_match "$1" && return 0
	_fs=$NM_LKM_SAY; NM_LKM_SAY=:; _fr=1
	for _fk in "$NM_LKM_DEVICE_KO" "$NM_LKM_DEVICE_KO.prev"; do
		case "$(nm_lkm_release "$_fk")" in "$(nm_lkm_kver)".*) nm_lkm_gen_ok "$_fk" && _fr=0 ;; esac
	done
	NM_LKM_SAY=$_fs
	return "$_fr"
}

nm_lkm_echo() {
	[ -n "$1" ] || return 0
	printf '%s\n' "$1" | while IFS= read -r _line; do
		[ -n "$_line" ] && $NM_LKM_SAY "    $_line"
	done
}

# The kernel's own words for the last refusals. No loader prints them, and without them a
# failed load is one line: module_layout, a trimmed or protected symbol, vermagic.
nm_lkm_kernel_reason() {
	command -v dmesg >/dev/null 2>&1 || return 0
	dmesg 2>/dev/null |
		grep -E 'nomount: (disagrees about|Unknown symbol|Protected symbol|version magic|exports protected|module is already loaded|built for another KMI generation)|module nomount: ' |
		tail -n 3 | sed 's/^\(\[[^]]*\] *\)*//'
}

# The guards' own failures, warn level or above (a healthy hide=1 load prints none), minus the
# loader's refusals of candidates tried before the one that loaded.
nm_lkm_guard_lines() {
	command -v dmesg >/dev/null 2>&1 || return 0
	dmesg -r 2>/dev/null | grep -E '^<[0-4]>' | sed 's/^<[0-9]*>\(\[[^]]*\] *\)*//' |
		grep '^nomount: ' |
		grep -vE '^nomount: (disagrees about|Unknown symbol|Protected symbol|version magic|exports protected|no symbol version|unknown parameter|built for another KMI generation)'
}

# The engine build a module file carries (NM_MODULE_VERSION is its one bare x.y.z string).
nm_lkm_build_of() {
	[ -f "$1" ] || return 0
	tr -c ' -~' '\n' < "$1" 2>/dev/null | grep -m 1 -xE '1\.[0-9]+\.[0-9]+'
}

# 0  it loaded and the engine answers.
# 2  it loaded, but nm_lkm_probe did not answer. A module only loads at all if
#    nomount_init() returned 0, which means the netlink socket is up - so the
#    ENGINE IS LIVE and what is broken is the probe: bin/<abi>/nm missing, built
#    for another ABI, or not executable after extraction. Reporting that as "no
#    module loads on this kernel" sent people to rebuild a kernel that was fine.
# 1  nothing went in. Try the next candidate.
#
# `rmmod nomount` between the attempts is kept for a dev build (`hide=0`) and is
# a no-op on a default one, which unlinks itself from the module list so rmmod
# cannot find it. It stays because removing it would change which attempts run,
# and the attempts after a successful load fail harmlessly either way: a second
# insmod of a live engine is refused on the netlink socket.
# $2 = "strict" -> do not use ko-loader for this module.
#
# ko-loader rewrites the module's vermagic to whatever the kernel asks for AND
# pre-resolves its undefined symbols out of /proc/kallsyms, writing each address
# in as SHN_ABS. simplify_symbols() only version-checks SHN_UNDEF symbols, so a
# pre-resolved one skips check_version() entirely. ksud insmod does the same two
# things. What is left is the module's own module_layout CRC (absent from
# the 6.12 and 6.18 ones) and, on 6.6+, the size of struct module.
#
# On a stock GKI kernel that is the ONLY way in: 7 to 51 of each module's imports
# are outside the KMI symbol list (lkm/kmi-imports/), so plain insmod stops at
# "Unknown symbol", or on 6.6+ "Protected symbol" for an unsigned module. A stock
# android16-6.12 .ko can never match a device's 6.12.x-android16-ab... build
# string either, and "same KMI => same layout" is the GKI contract.
#
# It is NOT meant for a module picked by guessing the KMI, which is what the
# "same version, other KMI" fallback in nm_lkm_load_best does, and only ever can
# on 5.10 and 5.15 -- the two versions shipping two KMIs each (android12/13 and
# android13/14). Strict mode leaves that path with plain insmod, so it loads only
# on a kernel that exports every import, a custom build without symbol trimming,
# where insmod checks each symbol's CRC. On a stock GKI a strict attempt fails.
# The branch-link backend patches each hooked call site into a direct branch, so a
# caller the guards do not block reaches the kernel with no exception. It is on unless
# the switch file exists without a 1 or 2 in it (touched, or 0), which puts every hook back
# on a kprobe (the pre-bl path). $1 = the module: one built before bl does not get it, or
# the kernel logs "unknown parameter 'bl' ignored" on every boot.
nm_lkm_params() {
	tr '\0' '\n' < "$1" 2>/dev/null | grep -q '^parm=bl:' || return 0
	_bl=1
	if [ -e "$NM_LKM_BL_SWITCH" ]; then
		_v=$(tr -dc 012 < "$NM_LKM_BL_SWITCH" 2>/dev/null | cut -c1)
		_bl=${_v:-0}
	fi
	echo "bl=$_bl"
}

nm_lkm_insert() {
	_ko="$1"
	_strict="${2:-}"
	[ -f "$_ko" ] || return 1
	nm_lkm_gen_ok "$_ko" || return 1
	_out=""
	_params=$(nm_lkm_params "$_ko")

	if [ "$_strict" != strict ] && command -v ksud >/dev/null 2>&1 &&
	   ksud -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
		if _out=$(ksud insmod "$_ko" ${_params:+"$_params"} 2>&1); then
			nm_lkm_probe && return 0
			return 2
		fi
		nm_lkm_echo "$_out"
		rmmod nomount 2>/dev/null
	fi

	if [ "$_strict" = strict ]; then
		$NM_LKM_SAY "    not using ko-loader or ksud insmod here: this module's KMI was guessed"
		$NM_LKM_SAY "    from the kernel version alone, so only plain insmod, which loads it"
		$NM_LKM_SAY "    only on a kernel that exports every symbol it imports"
	fi

	if [ "$_strict" != strict ] && [ -x "$NM_LKM_LOADER" ] && ! nm_lkm_kallsyms_ok; then
		$NM_LKM_SAY "    not using ko-loader: $NM_LKM_KALLSYMS shows no addresses here, and it would bind every import to 0"
	elif [ "$_strict" != strict ] && [ -x "$NM_LKM_LOADER" ]; then
		# ko-loader is the only step that can rewrite vermagic, so its output is
		# the one line that explains why a module did or did not go in. Throwing
		# it away left an install log with two "trying" lines and no reason.
		if _out=$("$NM_LKM_LOADER" "$_ko" ${_params:+"$_params"} 2>&1); then
			nm_lkm_echo "$_out"
			nm_lkm_probe && return 0
			return 2
		else
			nm_lkm_echo "$_out"
		fi
		rmmod nomount 2>/dev/null
	fi

	if command -v insmod >/dev/null 2>&1; then
		if _out=$(insmod "$_ko" ${_params:+"$_params"} 2>&1); then
			nm_lkm_probe && return 0
			return 2
		else
			nm_lkm_echo "$_out"
		fi
		rmmod nomount 2>/dev/null
	fi

	return 1
}

# Keep the module that worked OUTSIDE the module directory. Caching it inside
# $MODDIR looks tidier, but a module update replaces that directory: a user on
# a kernel with no built-in engine who updates to a --lite build would lose both
# the bundled set and the cached pick, and stop injecting with nothing to show
# for it. $NM_LKM_DEVICE_KO survives updates and is searched first anyway.
nm_lkm_keep() {
	_src="$1"; _dir="$2"; _kstrict="${3:-}"
	if [ -d "${NM_LKM_DEVICE_KO%/*}" ] || mkdir -p "${NM_LKM_DEVICE_KO%/*}" 2>/dev/null; then
		if cp -f "$_src" "$NM_LKM_DEVICE_KO" 2>/dev/null; then
			chmod 0600 "$NM_LKM_DEVICE_KO" 2>/dev/null
			# What it was picked for: after a kernel change, or for a guessed KMI, it must not
			# be the first candidate tried without the strict checks.
			printf 'kver=%s\nkmi=%s\nstrict=%s\n' "$(uname -r)" "$(nm_lkm_kmi)" \
				"$([ "$_kstrict" = strict ] && echo 1 || echo 0)" > "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null
			rm -f "$NM_LKM_DEVICE_KO.prev" "$NM_LKM_DEVICE_KO.prev.bundled" 2>/dev/null
			$NM_LKM_SAY "  kept it at $NM_LKM_DEVICE_KO so an update cannot remove it"
			return 0
		fi
	fi
	# Could not write outside the module: fall back to the in-module cache. A copy, so the
	# 6.18 module is still there under its own name after an OTA to the other generation.
	cp -f "$_src" "$_dir/nomount.ko" 2>/dev/null || mv -f "$_src" "$_dir/nomount.ko" 2>/dev/null
}

# A file built for exactly this kernel was put there by hand over a kept copy, whose marker
# would make it a guess. The zip's own modules never carry a phone's release.
nm_lkm_unmark_own() {
	[ -f "$NM_LKM_DEVICE_KO.bundled" ] && [ "$(nm_lkm_release "$NM_LKM_DEVICE_KO")" = "$(uname -r)" ] &&
		rm -f "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null
	return 0
}

# A kept bundled copy must not shadow a newer bundled set: an update sets it aside as
# .prev, tried last. Copies from before the marker existed carry a stock GKI vermagic,
# where a module built for this kernel carries its exact release; $1=recovery skips that test.
nm_lkm_retire_kept() {
	[ -f "$NM_LKM_DEVICE_KO" ] || return 0
	nm_lkm_unmark_own
	if [ ! -f "$NM_LKM_DEVICE_KO.bundled" ]; then
		[ "${1:-}" = recovery ] && return 0
		tr '\0' '\n' < "$NM_LKM_DEVICE_KO" 2>/dev/null | grep -aqx 'nomount_variant=lkm' || return 0
		_vm=$(tr '\0' '\n' < "$NM_LKM_DEVICE_KO" 2>/dev/null | grep -a -m1 '^vermagic=' | cut -d= -f2 | cut -d' ' -f1)
		[ -n "$_vm" ] && [ "$_vm" != "$(uname -r)" ] || return 0
	fi
	mv -f "$NM_LKM_DEVICE_KO" "$NM_LKM_DEVICE_KO.prev" 2>/dev/null || return 0
	# The marker goes with it: what it was picked for decides whether it may load non-strict.
	rm -f "$NM_LKM_DEVICE_KO.prev.bundled" 2>/dev/null
	[ -f "$NM_LKM_DEVICE_KO.bundled" ] &&
		mv -f "$NM_LKM_DEVICE_KO.bundled" "$NM_LKM_DEVICE_KO.prev.bundled" 2>/dev/null
	rm -f "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null
	$NM_LKM_SAY "  set the engine module kept by the previous install aside; this one's loads first"
}

nm_lkm_load_best() {
	_dir="$1"
	if nm_lkm_builtin; then
		# shellcheck disable=SC2034  # read by lib.sh and customize.sh
		NM_LKM_NOMATCH=builtin
		return 1
	fi
	_kver=$(nm_lkm_kver)
	_akver=$(nm_lkm_akver)
	_exact="$_dir/nomount-$(nm_lkm_kmi).ko"
	nm_lkm_match "$_dir"

	# A kernel-supplied module outranks everything else. On a custom kernel the
	# bundled per-KMI builds carry a stock GKI vermagic and cannot load at all,
	# and after a kernel update a previously selected one is stale for the same
	# reason - so this is tried first, every boot, and never cached over.
	# A load that the probe could not confirm (2) is still a load: stop, and
	# hand the caller the code so it can say which of the two happened.
	_kept=""; _kstrict=""; _restamp=""
	if [ -f "$NM_LKM_DEVICE_KO" ]; then
		nm_lkm_unmark_own
		if [ -f "$NM_LKM_DEVICE_KO.bundled" ]; then
			_kk=$(sed -n 's/^kver=//p' "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null)
			_kkmi=$(sed -n 's/^kmi=//p' "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null)
			[ "$(sed -n 's/^strict=//p' "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null)" = 1 ] && _kstrict=strict
			# Same KMI, new point release (a monthly OTA): the GKI contract keeps the layout, and
			# module_layout refuses the copy if it did not. Only a KMI change makes it a guess.
			if [ "$_kk" != "$(uname -r)" ] && [ -n "$_kkmi" ] && [ "$_kkmi" = "$(nm_lkm_kmi)" ] && [ -z "$_kstrict" ]; then
				$NM_LKM_SAY "  trying $NM_LKM_DEVICE_KO (kept for $_kkmi, this kernel's KMI)"
				_restamp=1
			elif [ "$_kk" != "$(uname -r)" ]; then
				_kept=stale
				$NM_LKM_SAY "  the kept module was picked for ${_kk:-another kernel}: trying the bundled set first"
			else
				$NM_LKM_SAY "  trying $NM_LKM_DEVICE_KO (kept from an earlier install)"
			fi
		else
			# Hand-placed for one kernel and still here after a flash: the bundled set first,
			# then this one strict, the way the update path treats it. With no bundled set (--lite)
			# a CI build's vermagic never equals uname -r, so there only another x.y is stale.
			_vm=""
			tr '\0' '\n' < "$NM_LKM_DEVICE_KO" 2>/dev/null | grep -aqx 'nomount_variant=lkm' &&
				_vm=$(tr '\0' '\n' < "$NM_LKM_DEVICE_KO" 2>/dev/null | grep -a -m1 '^vermagic=' | cut -d= -f2 | cut -d' ' -f1)
			if [ -n "$_vm" ] && [ "$_vm" != "$(uname -r)" ] &&
				{ [ -d "$_dir" ] || [ "$(echo "$_vm" | cut -d. -f1-2)" != "$(uname -r | cut -d. -f1-2)" ]; }; then
				_kept=stale
				$NM_LKM_SAY "  $NM_LKM_DEVICE_KO was built for $_vm: trying the bundled set first"
			else
				$NM_LKM_SAY "  trying $NM_LKM_DEVICE_KO (kernel-supplied)"
			fi
			unset _vm
		fi
		if [ "$_kept" != stale ]; then
			nm_lkm_insert "$NM_LKM_DEVICE_KO" $_kstrict; _rc=$?
			if [ "$_rc" != 1 ]; then
				NM_LKM_SOURCE=device
				[ "${_restamp:-}" = 1 ] && printf 'kver=%s\nkmi=%s\nstrict=0\n' "$(uname -r)" "$(nm_lkm_kmi)" \
					> "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null
				return "$_rc"
			fi
		fi
	fi

	if [ ! -d "$_dir" ]; then
		nm_lkm_try_kept_stale && return 0
		[ "$_rc" = 2 ] && return 2
		nm_lkm_try_prev
		return
	fi

	# The one picked on an earlier boot. Falling through when it fails is the
	# point: a kernel update invalidates it and the search has to carry on.
	if [ -f "$_dir/nomount.ko" ]; then
		$NM_LKM_SAY "  trying the module selected on an earlier boot"
		nm_lkm_insert "$_dir/nomount.ko"; _rc=$?
		if [ "$_rc" != 1 ]; then
			NM_LKM_SOURCE=cached
			return "$_rc"
		fi
		rm -f "$_dir/nomount.ko" 2>/dev/null
	fi

	case "$NM_LKM_NOMATCH" in
		generation)
			$NM_LKM_SAY "  this zip has no ${_akver:+$_akver-}${_kver} engine module for KMI generation $(nm_lkm_gen | grep . || echo unknown)" ;;
		pruned)
			$NM_LKM_SAY "  no engine module for ${_akver:-this kernel}-${_kver} left: the zip's other modules were removed once one loaded on an earlier kernel" ;;
		1)
			$NM_LKM_SAY "  this zip has no engine module for ${_akver:-this kernel}-${_kver}" ;;
	esac
	if [ -n "$_akver" ] && [ -f "$_exact" ]; then
		$NM_LKM_SAY "  trying $(nm_lkm_kmi) (exact KMI match)"
		nm_lkm_insert "$_exact"; _rc=$?
		if [ "$_rc" != 1 ]; then
			nm_lkm_keep "$_exact" "$_dir"
			NM_LKM_SOURCE=bundled
			return "$_rc"
		fi
	fi

	for _ko in "$_dir"/nomount-*-"${_kver}".ko; do
		[ -f "$_ko" ] || continue
		[ "$_ko" = "$_exact" ] && continue
		$NM_LKM_SAY "  trying $(basename "$_ko") (same version, other KMI)"
		# strict: the KMI here is a GUESS off uname's major.minor, so the kernel's
		# own vermagic check is the only thing standing between us and a module
		# built against a different task_struct. See nm_lkm_insert.
		nm_lkm_insert "$_ko" strict; _rc=$?
		if [ "$_rc" != 1 ]; then
			nm_lkm_keep "$_ko" "$_dir" strict
			NM_LKM_SOURCE=bundled
			return "$_rc"
		fi
	done

	nm_lkm_try_kept_stale && return 0
	[ "$_rc" = 2 ] && return 2
	nm_lkm_try_prev
}

# A kept module whose kernel has changed is a guess now: tried after the bundled set, strict.
nm_lkm_try_kept_stale() {
	_rc=1
	[ "$_kept" = stale ] && [ -f "$NM_LKM_DEVICE_KO" ] || return 1
	$NM_LKM_SAY "  trying $NM_LKM_DEVICE_KO, kept for another kernel (strict)"
	nm_lkm_insert "$NM_LKM_DEVICE_KO" strict; _rc=$?
	if [ "$_rc" != 1 ]; then
		NM_LKM_SOURCE=device
		printf 'kver=%s\nkmi=%s\nstrict=1\n' "$(uname -r)" "$(nm_lkm_kmi)" > "$NM_LKM_DEVICE_KO.bundled" 2>/dev/null
	fi
	[ "$_rc" = 0 ]
}

# Strict unless its marker says it was an exact pick for this kernel or its KMI: a .prev
# picked by guessing, or of unknown origin, gets the CRC checks the fallback loop gets.
nm_lkm_try_prev() {
	[ -f "$NM_LKM_DEVICE_KO.prev" ] || return 1
	_pstrict=strict
	_pm="$NM_LKM_DEVICE_KO.prev.bundled"
	if [ -f "$_pm" ] && [ "$(sed -n 's/^strict=//p' "$_pm" 2>/dev/null)" = 0 ]; then
		_pk=$(sed -n 's/^kver=//p' "$_pm" 2>/dev/null)
		_pkmi=$(sed -n 's/^kmi=//p' "$_pm" 2>/dev/null)
		if [ "$_pk" = "$(uname -r)" ] || { [ -n "$_pkmi" ] && [ "$_pkmi" = "$(nm_lkm_kmi)" ]; }; then
			_pstrict=""
		fi
	fi
	$NM_LKM_SAY "  trying the module kept before this update (nothing newer loads${_pstrict:+; strict})"
	nm_lkm_insert "$NM_LKM_DEVICE_KO.prev" $_pstrict; _rc=$?
	[ "$_rc" != 1 ] && NM_LKM_SOURCE=previous
	return "$_rc"
}

nm_lkm_prune() {
	# Keep the bundled set when the kernel supplied the module: it is the only
	# fallback left if that file is gone after the next kernel. And after a load of
	# the copy from before an update: the newer set is what the next kernel tries first.
	case "$NM_LKM_SOURCE" in device|previous) return 0 ;; esac
	# An OTA can move 6.18 to the next generation, so its other generations stay.
	for _pf in "$1"/nomount-*.ko; do
		[ -f "$_pf" ] || continue
		case "$_pf" in *-"$(nm_lkm_kver)"-[0-9]*.ko) continue ;; esac
		# Listed, so a later kernel's boot knows this zip had its module.
		echo "${_pf##*/}" >> "$1/.pruned" 2>/dev/null
		rm -f "$_pf" 2>/dev/null
	done
}
