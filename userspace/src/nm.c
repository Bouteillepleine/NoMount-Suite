#include "nm.h"

__attribute__((noreturn, used))
void c_main(long *sp) {
    struct nm_mem mem __attribute__((aligned(16)));
    long argc = *sp;
    char **argv = (char **)(sp + 1);
    int exit_code = 1;

    if (argc < 2) {
        print_err("nm <command>\n");
        goto do_exit;
    }

    /* tests/nm-argv-check.py builds with -DNM_TEST_FD=3 and plays the engine on that fd. */
#ifdef NM_TEST_FD
    int fd = NM_TEST_FD;
#else
    int fd = sys3(SYS_SOCKET, AF_NETLINK, SOCK_RAW, NOMOUNT_NL_PROTO);
#endif
    if (fd < 0) {
        unsigned int sock_err = (unsigned int)-fd;
        print_err("nm: cannot open the NoMount netlink socket on proto ");
        print_num(2, NOMOUNT_NL_PROTO);
        print_err(" (errno ");
        print_num(2, sock_err);
        print_err(") - ");
        if (sock_err == 1 || sock_err == 13)
            print_err("the socket was denied, so the engine may well be loaded; check SELinux "
                      "for a denied netlink_socket create and the domain running nm\n");
        else if (sock_err == 93 || sock_err == 97)
            print_err("this kernel has no NoMount engine (CONFIG_NOMOUNT), nm and the kernel "
                      "were built with different NOMOUNT_NL_PROTO values, or nm is not in the "
                      "initial network namespace\n");
        else
            print_err("check dmesg for a nomount line at boot\n");
        exit_code = NM_EXIT_NO_ENGINE; goto do_exit;
    }
    set_recv_timeout(fd);

    static const struct { const char *name; char op; } nm_cmds[] = {
        { "add", 'a' },   { "del", 'd' },     { "w", 'w' },
        { "block", 'b' }, { "unblock", 'u' },  { "clear", 'c' },
        { "list", 'l' },  { "l", 'l' },        { "v", 'v' },
        { "k", 'k' },     { "knobs", 'n' },
        /* Morphe and anything else written against upstream's CLI call
         * `nm version` and `nm rule add|del`. Same engine, same answers.
         */
        { "version", 'v' }, { "rule", 'R' },
    };
    char cmd = 0;
    for (unsigned int ci = 0; ci < sizeof(nm_cmds) / sizeof(nm_cmds[0]); ci++) {
        if (strcmp(argv[1], nm_cmds[ci].name) == 0) { cmd = nm_cmds[ci].op; break; }
    }
    if (!cmd) {
        print_err("nm: unknown command\n");
        exit_code = 3; goto do_exit;
    }
    const unsigned int target_uid = 0;
    unsigned int add_flags = 0;
    const char *p_args[64];
    int p_count = 0;
    unsigned int sc_uid = 0, sc_uid_end = 0, sc_deny[NM_DENY_MAX];
    int sc_deny_n = 0;
    int scoped = 0;
    int uid_kind = 0;
    int arg_start = 2;

    if (cmd == 'R') {
        if (argc < 3) { print_err("nm: rule add|del|list\n"); exit_code = 3; goto do_exit; }
        if (strcmp(argv[2], "add") == 0) cmd = 'A';
        else if (strcmp(argv[2], "del") == 0) cmd = 'D';
        else if (strcmp(argv[2], "list") == 0) cmd = 'l';
        else { print_err("nm: rule add|del|list\n"); exit_code = 3; goto do_exit; }
        arg_start = 3;
    }

    for (int i = arg_start; i < argc; i++) {
        if (strcmp(argv[i], "--public") == 0) {
            add_flags |= 64;
        } else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            if (uid_kind == 2) goto uid_both;
            uid_kind = 1;
            if (parse_u32(argv[++i], &sc_uid)) {
                print_err("nm: --uid takes a number\n"); exit_code = 3; goto do_exit; }
            /* uid 0 with no end is the unscoped marker, the same collapse as `0-0`. */
            if (sc_uid == 0) {
                print_err("nm: --uid 0 is the unscoped marker on the wire, so it would be\n"
                          "    sent as a rule visible to every user. --uid 100000 names\n"
                          "    appid 0 in every user.\n");
                exit_code = 3; goto do_exit;
            }
            scoped = 1;
        } else if (strcmp(argv[i], "--uid-range") == 0 && i + 1 < argc) {
            if (uid_kind == 1) goto uid_both;
            uid_kind = 2;
            if (parse_range(argv[++i], &sc_uid, &sc_uid_end)) {
                print_err("nm: --uid-range takes all or A-B\n"); exit_code = 3; goto do_exit; }
            /* A range whose end is 0 cannot be put on the wire: uid_end 0 IS the
             * absent-marker (nomount.h, NOMOUNT_ATTR_UID), so the engine would read
             * `0-0` as "this appid, under every user" -- a globally visible rule
             * instead of the single uid asked for. The old fix-up here was
             * `if (!sc_uid_end) sc_uid_end = sc_uid;`, which silently turned `0-0`
             * into exactly that, and `5-0` into `5-5` rather than rejecting a
             * reversed range. The engine cannot catch either: nm_scope_invalid()
             * guards `uid_end && uid_end < uid`, and a 0 end fails its first test.
             * So it is refused here, which is the only place that can tell the
             * difference. `--uid-range all` is unaffected: it sets 0xFFFFFFFF. */
            if (sc_uid_end == 0) {
                print_err("nm: --uid-range end 0 is the absent-marker on the wire, so a\n"
                          "    range ending at 0 would be sent as a rule visible to every\n"
                          "    user. Use --uid for a single appid, or all for every uid.\n");
                exit_code = 3; goto do_exit; }
            scoped = 1;
        } else if (strcmp(argv[i], "--uid-excluded") == 0 && i + 1 < argc) {
            if (parse_appid_list(argv[++i], sc_deny, NM_DENY_MAX, &sc_deny_n)) {
                print_err("nm: --uid-excluded takes up to 8 distinct appids, "
                          "each below 100000, comma separated (e.g. 10397,10170) "
                          "or as a range (e.g. 1000-1000)\n");
                exit_code = 3; goto do_exit; }
            scoped = 1;
        } else if (argv[i][0] == '-' && argv[i][1] == '-') {
            print_err("nm: unknown option\n");
            exit_code = 3; goto do_exit;
        } else if (p_count < 64) {
            p_args[p_count++] = argv[i];
        } else {
            print_err("nm: too many arguments (max 64)\n");
            exit_code = 3; goto do_exit;
        }
    }

    /* The batch header has no room for a scope and keeps its legacy layout on purpose, so a
     * scoped add/del takes the same attribute path as `nm rule add|del` -- one rule at a
     * time, and with that path's refusal of an engine older than 36. Parsing the flags and
     * sending the batch anyway wrote target_uid 0 into every header, i.e. served the rule to
     * every uid, and still exited 0. */
    if (scoped && (cmd == 'a' || cmd == 'd')) {
        if (p_count > 1 + (cmd == 'a')) {
            print_err("nm: --uid/--uid-range/--uid-excluded take one rule at a time\n");
            exit_code = 3; goto do_exit;
        }
        cmd = (cmd == 'a') ? 'A' : 'D';
    } else if (scoped && cmd == 'w') {
        print_err("nm: w has no scoped form - whiteout everyone with `nm w <path>`, or scope "
                  "a rule with `nm rule add --uid ...`\n");
        exit_code = 3; goto do_exit;
    } else if (scoped && cmd != 'A' && cmd != 'D') {
        /* `nm clear --uid X` sent a bare CLEAR_ALL: every rule and the uid hide list. */
        print_err("nm: --uid/--uid-range/--uid-excluded apply only to add, del and "
                  "rule add|del\n");
        exit_code = 3; goto do_exit;
    }
    if ((cmd == 'b' || cmd == 'u') && p_count > 1) {
        print_err((cmd == 'b') ? "nm: block takes one uid at a time\n"
                               : "nm: unblock takes one uid at a time\n");
        exit_code = 3; goto do_exit;
    }

    if (cmd == 'a' || cmd == 'd' || cmd == 'w') {
        int step = 1 + (cmd == 'a');
        if (p_count < step) { print_err("nm: missing operand\n"); exit_code = 3; goto do_exit; }
        if (p_count % step) { print_err("nm: odd number of add operands\n"); exit_code = 3; goto do_exit; }

        const char *cwd = (sys3(SYS_GETCWD, (long)mem.cwd_buf, PATH_MAX, 0) > 0) ? mem.cwd_buf : "/";
        char *cursor = mem.payload;

        int target_cmd = 2 + (cmd == 'd');
        exit_code = 0;

        for (int i = 0; i + step - 1 < p_count; i += step) {
            char *v_end = resolve_path(mem.v_resolved, cwd, p_args[i]);
            int v_len = v_end ? (int)(v_end - mem.v_resolved) : 0;
            if (!v_len) { print_err("nm: path too long: "); print_err(p_args[i]); print_err("\n");
                          exit_code = 3; continue; }

            int r_len = 0;
            if (cmd == 'a') {
                char *r_end = resolve_path(mem.r_resolved, cwd, p_args[i+1]);
                r_len = r_end ? (int)(r_end - mem.r_resolved) : 0;
                if (!r_len) { print_err("nm: path too long: "); print_err(p_args[i+1]); print_err("\n");
                              exit_code = 3; continue; }
            }

            int header_size = (target_cmd == 2) ? 12 : 6;
            if ((cursor - mem.payload) + header_size + v_len + r_len > MAX_PAYLOAD) {
                int rc = do_nm_cmd(fd,target_cmd, 6, mem.payload, cursor - mem.payload, 5, &mem);
                if (nm_timed_out(rc)) goto do_timeout;
                if (rc < 0) print_refused("this batch", rc);
                exit_code |= (rc < 0);
                cursor = mem.payload;
            }

            if (target_cmd == 2) {
                unsigned int hdr_flags = (cmd == 'w') ? 4u : add_flags;
                unsigned short hv = (unsigned short)v_len, hr = (unsigned short)r_len;
                memcpy(cursor + 0, &hdr_flags, 4);
                memcpy(cursor + 4, &target_uid, 4);
                memcpy(cursor + 8, &hv, 2);
                memcpy(cursor + 10, &hr, 2);
                memcpy(cursor + 12, mem.v_resolved, v_len);
                if (r_len > 0) memcpy(cursor + 12 + v_len, mem.r_resolved, r_len);
                cursor += 12 + v_len + r_len;
            } else {
                unsigned short hv = (unsigned short)v_len;
                memcpy(cursor + 0, &target_uid, 4);
                memcpy(cursor + 4, &hv, 2);
                memcpy(cursor + 6, mem.v_resolved, v_len);
                cursor += 6 + v_len;
            }
        }

        if (cursor > mem.payload) {
            int rc = do_nm_cmd(fd,target_cmd, 6, mem.payload, cursor - mem.payload, 5, &mem);
            if (nm_timed_out(rc)) goto do_timeout;
            if (rc < 0) print_refused("this batch", rc);
            exit_code |= (rc < 0);
        }

        goto do_exit;

    } else if (cmd == 'b' || cmd == 'u') {
        if (p_count < 1) { print_err("nm: missing uid\n"); exit_code = 3; goto do_exit; }
        unsigned int uid = 0; const char *s = p_args[0];
        int ndig = 0;
        if (!*s) goto bad_uid;
        while (*s) {
            if (*s < '0' || *s > '9') goto bad_uid;
            if (++ndig > 10 || uid > 429496729u ||
                (uid == 429496729u && *s > '5')) goto bad_uid;
            uid = (uid << 3) + (uid << 1) + (*s++ - '0');
        }
        int rc = do_nm_cmd(fd,6 - (cmd == 'b'), 4, &uid, 4, 5, &mem);
        if (nm_timed_out(rc)) goto do_timeout;
        if (rc < 0) print_refused((cmd == 'b') ? "block" : "unblock", rc);
        exit_code = (rc < 0);
        goto do_exit;

    } else if (cmd == 'k') {
        int knob = -1;
        const char *val;
        int vlen = 0;

        static const struct { const char *name; int knob; } nm_knobs[] = {
            { "d", 4 }, { "i", 5 }, { "p", 6 }, { "g", 7 },
        };
        if (p_count < 1) { print_err("nm: missing knob\n"); exit_code = 3; goto do_exit; }
        for (unsigned int ki = 0; ki < sizeof(nm_knobs) / sizeof(nm_knobs[0]); ki++) {
            if (strcmp(p_args[0], nm_knobs[ki].name) == 0) { knob = nm_knobs[ki].knob; break; }
        }
        if (knob < 0) {
            print_err("nm: unknown knob\n");
            exit_code = 3; goto do_exit;
        }
        val = (p_count > 1) ? p_args[1] : "";
        while (val[vlen]) vlen++;
        if (4 + vlen > MAX_PAYLOAD) { print_err("nm: knob value too long\n"); exit_code = 3; goto do_exit; }
        *(unsigned int *)mem.payload = (unsigned int)knob;
        if (vlen) memcpy(mem.payload + 4, val, vlen);
        int rc = do_nm_cmd(fd, 9, 6, mem.payload, 4 + vlen, 5, &mem);
        if (nm_timed_out(rc)) goto do_timeout;
        if (rc < 0) print_refused("this knob", rc);
        exit_code = (rc < 0);
        goto do_exit;

    } else if (cmd == 'c') {
        int rc = do_nm_cmd(fd,4, 0, (void *)0, 0, 5, &mem);
        if (nm_timed_out(rc)) goto do_timeout;
        if (rc < 0) print_refused("clear", rc);
        exit_code = (rc < 0);
        goto do_exit;

    } else if (cmd == 'A' || cmd == 'D') {
        /* Single scoped rule, sent as attributes rather than through the batch
         * payload: the batch header has no room for a scope and keeps its
         * layout, so it stays legacy-shaped on purpose.
         */
        int want = (cmd == 'A') ? 2 : 1;
        if (p_count < want) { print_err("nm: missing operand\n"); exit_code = 3; goto do_exit; }
        if (p_count > want) {
            print_err("nm: rule add|del take one rule at a time\n");
            exit_code = 3; goto do_exit;
        }

        if (scoped) {
            /* An engine older than 35 silently ignores the scope attributes and
             * serves the rule to everyone. Refuse rather than hand back a
             * narrower promise than the kernel will keep.
             */
            int vrx = do_nm_cmd(fd, 1, 0, (void *)0, 0, 1, &mem);
            unsigned int *ver = (vrx >= 16) ? get_attr(mem.rx_buf, 5, 4) : (void *)0;
            if (nm_timed_out(vrx)) goto do_timeout;
            if (vrx < 0) {
                print_refused("the version query", vrx);
                exit_code = 1; goto do_exit;
            }
            if (!ver || *ver < 36) {
                print_err("nm: this engine is too old for --uid/--uid-range/--uid-excluded "
                          "(needs 36, has ");
                if (ver) print_num(2, *ver); else print_err("none");
                print_err(") - it would serve the rule to every uid instead\n");
                exit_code = 1; goto do_exit;
            }
        }

        {
            const char *cwd = (sys3(SYS_GETCWD, (long)mem.cwd_buf, PATH_MAX, 0) > 0) ? mem.cwd_buf : "/";
            char *v_end = resolve_path(mem.v_resolved, cwd, p_args[0]);
            int v_len = v_end ? (int)(v_end - mem.v_resolved) : 0;
            int r_len = 0;
            struct nm_attr at[7];
            int n = 0;

            if (!v_len) { print_err("nm: path too long\n"); exit_code = 3; goto do_exit; }
            mem.v_resolved[v_len] = 0;
            at[n].type = 1; at[n].len = (unsigned short)(v_len + 1); at[n].data = mem.v_resolved; n++;

            if (cmd == 'A') {
                char *r_end = resolve_path(mem.r_resolved, cwd, p_args[1]);
                r_len = r_end ? (int)(r_end - mem.r_resolved) : 0;
                if (!r_len) { print_err("nm: path too long\n"); exit_code = 3; goto do_exit; }
                mem.r_resolved[r_len] = 0;
                at[n].type = 2; at[n].len = (unsigned short)(r_len + 1); at[n].data = mem.r_resolved; n++;
                at[n].type = 3; at[n].len = 4; at[n].data = &add_flags; n++;
            }
            at[n].type = 4;  at[n].len = 4; at[n].data = &sc_uid;      n++;
            if (sc_uid_end) { at[n].type = 9;  at[n].len = 4; at[n].data = &sc_uid_end; n++; }
            if (sc_deny_n) {
                at[n].type = 10;
                at[n].len  = (unsigned short)(sc_deny_n * 4);
                at[n].data = sc_deny; n++;
            }

            int rc = do_nm_cmd_multi(fd, (cmd == 'A') ? 2 : 3, at, n, 5, &mem);
            if (nm_timed_out(rc)) goto do_timeout;
            if (rc < 0) { print_refused((cmd == 'A') ? "the rule" : "the delete", rc);
                          exit_code = 1; goto do_exit; }
            exit_code = 0; goto do_exit;
        }

    } else if (cmd == 'v') {
        int vlen_rx = do_nm_cmd(fd, 1, 0, (void *)0, 0, 1, &mem);
        if (nm_timed_out(vlen_rx)) goto do_timeout;
        struct nlmsghdr *vh = (struct nlmsghdr *)mem.rx_buf;
        if (vlen_rx >= 16 && vh->nlmsg_len <= (unsigned int)vlen_rx) {
            unsigned int *ver = get_attr(mem.rx_buf, 5, 4);
            if (ver) {
                char *modver = get_attr_str(mem.rx_buf, 7);
                print_uint(*ver);
                if (modver) { print_str(" "); print_str(modver); }
                print_str("\n");
                exit_code = 0; goto do_exit;
            }
        }
        if (vlen_rx < 0) print_refused("the version query", vlen_rx);
        else print_err("nm: the engine did not answer with a version - it may be too old, or "
                       "built with a different NOMOUNT_NL_PROTO\n");
        exit_code = 1; goto do_exit;

    } else if (cmd == 'n') {
        /* The same GET_VERSION round trip, read for its knobs attribute instead.
         * `v` is not extended with a third field because callers scrape it for
         * digits, and an engine that answers a version but no knobs must stay
         * distinguishable from one that reports them as zero. */
        int klen = do_nm_cmd(fd, 1, 0, (void *)0, 0, 1, &mem);
        struct nlmsghdr *kh = (struct nlmsghdr *)mem.rx_buf;

        if (nm_timed_out(klen)) goto do_timeout;
        if (klen >= 16 && kh->nlmsg_len <= (unsigned int)klen) {
            unsigned int *kn = get_attr(mem.rx_buf, 8, 4);
            if (kn) {
                print_str("isolated=");
                print_uint(*kn & 3);
                print_str(" erofs=");
                print_uint((*kn >> 2) & 1);
                print_str("\n");
                exit_code = 0; goto do_exit;
            }
        }
        if (klen < 0) print_refused("the knob query", klen);
        else print_err("nm: this engine answers no knob state - it predates the "
                       "read-back, so what it holds cannot be checked\n");
        exit_code = 1; goto do_exit;

    } else if (cmd == 'l') {
        int is_uids = 0, is_gh = 0, is_ph = 0, is_st = 0;
        for (int i = 0; i < p_count; i++) {
            const char *a = p_args[i];
            if (a[0] && !a[1]) {
                if (a[0] == 'u') { is_uids = 1; continue; }
                if (a[0] == 'g') { is_gh = 1; continue; }
                if (a[0] == 'p') { is_ph = 1; continue; }
                if (a[0] == 's') { is_st = 1; continue; }
            }
            print_err("nm: unknown list option\n");
            exit_code = 3; goto do_exit;
        }

        int target_cmd = is_gh ? 11 : is_ph ? 10 : is_uids ? 8 : 7;
        int len = do_nm_cmd(fd,target_cmd, 0, (void *)0, 0, 0x301, &mem);
        int first = 1;
        if (nm_timed_out(len)) goto do_timeout;
        if (len < 0) goto list_refused;
        exit_code = 0;
        if (is_uids) print_str("[\n");

        while (len > 0) {
            for (struct nlmsghdr *msg = (void *)mem.rx_buf;
                    len >= 16 && msg->nlmsg_len >= 16 && msg->nlmsg_len <= (unsigned int)len;
                    len -= msg->nlmsg_len, msg = (void *)((char *)msg + msg->nlmsg_len)) {
                if (msg->nlmsg_type == 3) {
                    if (msg->nlmsg_len >= 20 && *(int *)((char *)msg + 16)) {
                        print_refused("this dump at its end", *(int *)((char *)msg + 16));
                        print_err("nm: the rule list above is INCOMPLETE\n");
                        exit_code = 4;
                    }
                    goto list_done;
                }
                if (msg->nlmsg_type == 2) {
                    if (msg->nlmsg_len < 20) {
                        print_err("nm: the kernel ended this dump with a truncated error reply\n");
                        exit_code = 4;
                    } else if (*(int *)((char *)msg + 16)) {
                        print_refused("this dump partway through", *(int *)((char *)msg + 16));
                        exit_code = 4;
                    }
                    goto list_done;
                }

                if (is_gh || is_ph) {
                    char *rule = get_attr_str(msg, 1);
                    if (rule) { print_str(rule); print_str("\n"); }
                } else if (is_uids) {
                    unsigned int *uid = get_attr(msg, 4, 4);
                    if (uid) {
                        if (!first) print_str(",\n");
                        print_str("  "); print_uint(*uid);
                        first = 0;
                    }
                } else {
                    char *v = get_attr_str(msg, 1);
                    char *r = get_attr_str(msg, 2);
                    unsigned int *flags = get_attr(msg, 3, 4);
                    unsigned int *uid = get_attr(msg, 4, 4);
                    unsigned int *uid_end = get_attr(msg, 9, 4);
                    unsigned int *deny = get_attr(msg, 10, 4);
                    int deny_n = deny
                        ? ((int)*(unsigned short *)((char *)deny - 4) - 4) / 4 : 0;
                    if (deny_n > NM_DENY_MAX) deny_n = NM_DENY_MAX;

                    if (v && r) {
                        int is_whiteout    = (flags && (*flags & 4));
                        int is_virtual_dir = (flags && (*flags & 2)); 
                        int is_public      = (flags && (*flags & 64));

                        /* A prefix: a target starts with '/', so no path can fake it. */
                        if (is_st && flags && (*flags & 32)) print_str("(stock) ");
                        print_str(v);
                        if (is_whiteout) print_str(" (whiteout)");
                        else if (is_virtual_dir) print_str(" (virtual dir)");
                        else { print_str(" -> "); print_str(r); }
                        if (is_public) print_str(" (public)");
                        if (uid && *uid != 0) { print_str(" [UID: "); print_uint(*uid); print_str("]"); }
                        /* Only printed when set, so a legacy rule's line is
                         * unchanged. A reader that wants to DELETE a rule needs
                         * these: the delete key is the whole scope.
                         */
                        if (uid_end && *uid_end) {
                            print_str(" [SCOPE: "); print_uint(uid ? *uid : 0);
                            print_str("-"); print_uint(*uid_end); print_str("]");
                        }
                        if (deny_n > 0) {
                            print_str(" [DENY: ");
                            for (int di = 0; di < deny_n; di++) {
                                if (di) print_str(",");
                                print_uint(deny[di]);
                            }
                            print_str("]");
                        }
                        print_str("\n");
                    }
                }
            }
            len = nm_read(fd, &mem);
            if (nm_timed_out(len)) goto do_timeout;
        }
        exit_code = 4;
        print_err("nm: rule dump ended early - list is incomplete\n");
        goto do_exit;
list_refused:
        exit_code = 4;
        if (len != -22 && len != -95) {
            print_refused("this dump", len);
            goto do_exit;
        }
        print_err("nm: the kernel refused this dump - unsupported command, or an engine "
                  "too old to have it\n");
        goto do_exit;
list_done:
        if (is_uids) print_str("\n]\n");
    }
    goto do_exit;

uid_both:
    print_err("nm: --uid and --uid-range cannot be combined\n");
    exit_code = 3; goto do_exit;

bad_uid:
    print_err("nm: uid must be 1-10 digits and fit in 32 bits\n");
    exit_code = 3;
    goto do_exit;

do_timeout:
    print_err("nm: no answer from the kernel (timed out)\n");
    exit_code = NM_EXIT_TIMEOUT;

do_exit:
    sys1(SYS_EXIT, exit_code);
    __builtin_unreachable();
}
