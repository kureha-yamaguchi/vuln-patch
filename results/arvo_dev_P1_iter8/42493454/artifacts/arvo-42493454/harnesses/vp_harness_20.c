#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL document that drives the H3 route:
 *   cil_post_db -> __evaluate_map_class -> cil_symtab_map
 *               -> __evaluate_map_perm_classperms -> __evaluate_classperms_list
 *
 * We declare a map class (classmap) at top level, then a classmapping inside
 * an optional that ALSO contains a deliberately unresolvable statement so the
 * optional is disabled, the AST is reset and re-resolved.  The classmapping
 * targets a real kernel class (non-map, non-set) so pre-verify may skip the
 * dangling CIL_CLASSPERMS item while post evaluation still walks it.
 *
 * The fuzzer owns the perm / class names: those bytes come straight from the
 * PoC payload, so libFuzzer can mutate the exact fields the ownership bug
 * depends on, over the full byte range (no clamping).
 */

static char *carve_name(const uint8_t *p, size_t n, size_t want)
{
    /* produce an identifier-ish token derived from fuzz bytes; keep it
       simple so the CIL parser accepts it as a name. */
    char *s = (char *)malloc(want + 1);
    if (!s)
        return NULL;
    size_t i;
    for (i = 0; i < want; i++) {
        uint8_t b = (n > 0) ? p[i % n] : (uint8_t)('a' + (i % 26));
        /* map to [a-z0-9_] so it is a legal CIL identifier */
        unsigned v = b % 37u;
        if (v < 26)
            s[i] = (char)('a' + v);
        else if (v < 36)
            s[i] = (char)('0' + (v - 26));
        else
            s[i] = '_';
    }
    /* first char must be a letter */
    if (want > 0 && !((s[0] >= 'a' && s[0] <= 'z')))
        s[0] = 'a';
    s[want] = '\0';
    return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cil_set_log_level(CIL_ERR);

    /* Carve two short names from the head of the input; the remainder is
       spliced in verbatim as the raw payload so the recorded PoC still maps
       validly into the parser. */
    size_t head = size < 8 ? size : 8;
    char *pname = carve_name(data, head, 4);
    char *cname = carve_name(data + (head / 2), size - (head / 2), 4);

    const uint8_t *payload = data + head;
    size_t payload_len = (size > head) ? size - head : 0;

    if (!pname || !cname) {
        free(pname);
        free(cname);
        return 0;
    }

    /* Fixed scaffold that forces the H3 dialect.  'nope' references an
       undeclared type inside the optional, disabling it after a resolve
       pass so the reset/re-resolve cycle runs over the classmapping. */
    static const char prelude[] =
        "(sid SID)\n"
        "(sidorder (SID))\n"
        "(type security_t)\n"
        "(class file (read write))\n"
        "(classorder (file))\n"
        "(category c0)\n"
        "(categoryorder (c0))\n"
        "(sensitivity s0)\n"
        "(sensitivityorder (s0))\n"
        "(sensitivitycategory s0 (c0))\n"
        "(allow security_t self (file (read)))\n"
        "(user system_u)\n"
        "(role object_r)\n"
        "(type_change security_t security_t file security_t)\n"
        "(roletype object_r security_t)\n"
        "(userrole system_u object_r)\n"
        "(userlevel system_u (s0))\n"
        "(userrange system_u ((s0)(s0 (c0))))\n"
        "(sidcontext SID (system_u object_r security_t ((s0)(s0 (c0)))))\n";

    /* classmap declared OUTSIDE the optional (survives reset);
       classmapping inside the optional that targets a real class 'file';
       typeattributeset referencing undeclared 'nope' forces disablement. */
    char body[512];
    int bn = snprintf(body, sizeof(body),
        "(classmap %s (%s))\n"
        "(optional o1\n"
        "  (classmapping %s %s (file (read)))\n"
        "  (typeattributeset nope (security_t))\n"
        ")\n"
        "(optional o2\n"
        "  (classmapping %s %s (file (write)))\n"
        "  (roletype undeclared_role_here security_t)\n"
        ")\n",
        cname, pname, cname, pname, cname, pname);
    if (bn < 0)
        bn = 0;

    size_t doclen = sizeof(prelude) - 1 + (size_t)bn + payload_len + 2;
    char *doc = (char *)malloc(doclen + 1);
    if (!doc) {
        free(pname);
        free(cname);
        return 0;
    }

    size_t off = 0;
    memcpy(doc + off, prelude, sizeof(prelude) - 1);
    off += sizeof(prelude) - 1;
    memcpy(doc + off, body, (size_t)bn);
    off += (size_t)bn;
    doc[off++] = '\n';
    /* splice the raw fuzz payload verbatim (same bytes->API mapping as the
       reference harness: it becomes part of the CIL text) */
    if (payload_len) {
        memcpy(doc + off, payload, payload_len);
        off += payload_len;
    }
    doc[off++] = '\n';
    doc[off] = '\0';

    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, 1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const uint8_t *)doc, off) != SEPOL_OK)
        goto out;

    /* cil_compile drives build_ast -> resolve_ast (reset/re-resolve on the
       disabled optionals) -> cil_post_process -> cil_post_db ->
       __evaluate_map_class -> cil_symtab_map -> __evaluate_map_perm_classperms.
       This is the H3 route (post evaluation of map-perm classperms). */
    if (cil_compile(db) != SEPOL_OK)
        goto out;

    /* NEW ROUTE: cil_write_policy_conf is not exercised by the pre-verify
       harness; it walks the resolved AST (cil_block_te_rules_to_policy ->
       cil_tree_walk) and re-touches classmapping / classperms state after
       post-process, a different consumer of the same shared pointers. */
    {
        FILE *devnull = fopen("/dev/null", "w");
        if (devnull) {
            cil_write_policy_conf(devnull, db);
            fclose(devnull);
        }
    }

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto out;

out:
    cil_db_destroy(&db);
    if (pdb)
        sepol_policydb_free(pdb);
    free(doc);
    free(pname);
    free(cname);
    return 0;
}