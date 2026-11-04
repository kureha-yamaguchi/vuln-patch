#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Drive the H4 route: a (common ...) / (classcommon ...) pair where the
 * common declaration lives inside an optional that the resolver disables,
 * forcing a reset + re-resolve of class state via cil_resolve_classcommon's
 * cil_symtab_map over class->perms.  We reach the region through the
 * policy.conf output path (cil_write_policy_conf) rather than the
 * build_policydb path the accepted harnesses use, and we drive the AST
 * manually through the public cil_resolve_ast entry point.
 */

static const char PRELUDE[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(class CFILE (read write))\n"
    "(classorder (CFILE))\n"
    "(type t1)\n"
    "(typeattributeset cil_gen_require t1)\n"
    "(role r1)\n"
    "(user u1)\n"
    "(userrole u1 r1)\n"
    "(userlevel u1 (s0))\n"
    "(userrange u1 ((s0)(s0)))\n"
    "(roletype r1 t1)\n"
    "(sensitivity s0)\n"
    "(sensitivityorder (s0))\n"
    "(category c0)\n"
    "(categoryorder (c0))\n"
    "(sensitivitycategory s0 (c0))\n"
    "(allow t1 self (CFILE (read)))\n"
    "(sidcontext SID (u1 r1 t1 ((s0 (c0)) (s0 (c0)))))\n";

/* The variant scaffold: a common + classcommon with the common body and the
 * optional-disabling reference carved from fuzz bytes.  The optional holds an
 * unresolvable reference so the resolver disables it and re-runs with a reset,
 * destroying the subtree while class/common state is dereferenced again. */
static char *build_input(const uint8_t *data, size_t size, size_t *out_len) {
    /* Carve two short fields from the head of the fuzz input and use the
     * remainder verbatim as extra CIL text spliced into the optional body,
     * preserving the reference harness's bytes->API mapping for the bulk. */
    size_t hdr = size < 8 ? size : 8;
    char permname[16];
    char commonname[16];
    size_t i, j;

    j = 0;
    for (i = 0; i < hdr && j < sizeof(permname) - 1; i++) {
        uint8_t c = data[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            permname[j++] = (char)c;
    }
    if (j == 0) { permname[j++] = 'p'; }
    permname[j] = '\0';

    j = 0;
    for (; i < size && i < hdr + 8 && j < sizeof(commonname) - 1; i++) {
        uint8_t c = data[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            commonname[j++] = (char)c;
    }
    if (j == 0) { commonname[j++] = 'q'; }
    commonname[j] = '\0';

    const uint8_t *rest = data + i;
    size_t rest_len = (i < size) ? (size - i) : 0;

    /* Assemble: prelude + common decl inside a disabled optional, plus the
     * classcommon binding it to CFILE, plus the raw fuzz tail inside the
     * optional so mutations explore new CIL statements under the failing
     * optional. */
    size_t cap = sizeof(PRELUDE) + rest_len + 512
                 + sizeof(permname) + sizeof(commonname) * 2;
    char *buf = (char *)malloc(cap + 1);
    if (!buf) return NULL;

    int n = snprintf(buf, cap + 1,
        "%s"
        "(common %s (%s))\n"
        "(optional o1\n"
        "  (common inner_%s (%s))\n"
        "  (classcommon CFILE inner_%s)\n"
        "  (type UNDECLARED_REF_TYPE_FORCE_DISABLE)\n"
        "  (allow UNDECLARED_REF_TYPE_FORCE_DISABLE self (CFILE (read)))\n",
        PRELUDE, commonname, permname,
        commonname, permname, commonname);
    if (n < 0) { free(buf); return NULL; }
    size_t len = (size_t)n;

    /* splice raw fuzz tail into the optional body */
    if (rest_len && len + rest_len + 32 < cap) {
        memcpy(buf + len, rest, rest_len);
        len += rest_len;
    }
    const char *tail = "\n)\n(classcommon CFILE "; /* close optional, add outer binding */
    size_t tl = strlen(tail);
    if (len + tl + sizeof(commonname) + 4 < cap) {
        memcpy(buf + len, tail, tl); len += tl;
        size_t cl = strlen(commonname);
        memcpy(buf + len, commonname, cl); len += cl;
        buf[len++] = ')';
        buf[len++] = '\n';
    }
    buf[len] = '\0';
    *out_len = len;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    size_t in_len = 0;
    char *input = build_input(data, size, &in_len);
    if (!input)
        return 0;

    struct cil_db *db = NULL;
    FILE *out = NULL;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);
    cil_set_disable_neverallow(db, 1);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, 1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const uint8_t *)input, in_len) != SEPOL_OK)
        goto done;

    /* NEW ROUTE: drive the pipeline through cil_compile to reach the
     * resolve/reset of classcommon (H4), then take the policy.conf output
     * route via cil_write_policy_conf instead of cil_build_policydb. */
    if (cil_compile(db) != SEPOL_OK)
        goto done;

    /* cil_write_policy_conf walks the resolved AST (cil_tree_walk ->
     * cil_te_rules_to_policy), reading class/common/perm state that the
     * disabled-optional reset must have left consistent.  This is a public
     * entry point no accepted harness in this set calls. */
    out = fopen("/dev/null", "w");
    if (!out)
        goto done;

    (void)cil_write_policy_conf(out, db);

done:
    if (out)
        fclose(out);
    cil_db_destroy(&db);
    free(input);
    return 0;
}