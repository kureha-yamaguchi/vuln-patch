#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "dwarf.h"
#include "libdwarf.h"

/* H4: dwarf_srcfiles via the alternate DW_AT_stmt_list form-resolution
   branches (DW_FORM_addr / DW_FORM_data8 / data4 / sec_offset).
   New route: drive dwarf_attr / dwarf_whatform / dwarf_formaddr /
   dwarf_global_formref directly on the stmt_list attribute (none of
   these are called by the accepted set) BEFORE the anchored
   dwarf_srcfiles call, so the fixed build explores this path. */

static int consume_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, errp);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* Exercise the stmt_list form-resolution branches explicitly, mirroring
   the arithmetic dwarf_srcfiles does, then run an oracle before the
   anchored call. */
static void probe_stmt_list(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
    Dwarf_Attribute stmt_attr = 0;
    Dwarf_Half form = 0;
    int res;

    res = dwarf_attr(die, DW_AT_stmt_list, &stmt_attr, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }
        /* No stmt_list on this die; still try srcfiles (it will
           return NO_ENTRY). */
        consume_srcfiles(dbg, die, errp);
        if (errp && *errp) { dwarf_dealloc_error(dbg, *errp); *errp = 0; }
        return;
    }

    res = dwarf_whatform(stmt_attr, &form, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Unsigned off = 0;
        int haveoff = 0;

        if (form == DW_FORM_addr) {
            /* The quirky DW_FORM_addr stmt_list branch. */
            Dwarf_Addr addr = 0;
            int ar = dwarf_formaddr(stmt_attr, &addr, errp);
            if (ar == DW_DLV_OK) {
                off = (Dwarf_Unsigned)addr;
                haveoff = 1;
            } else if (ar == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        } else if (form == DW_FORM_data4 || form == DW_FORM_data8 ||
                   form == DW_FORM_sec_offset || form == DW_FORM_GNU_ref_alt) {
            int gr = dwarf_global_formref(stmt_attr, &off, errp);
            if (gr == DW_DLV_OK) {
                haveoff = 1;
            } else if (gr == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }
        (void)haveoff;
        (void)off;
        /* Oracle: whatform must be stable/idempotent -- a second query
           of the same attribute must yield the same form. */
        {
            Dwarf_Half form2 = 0;
            int r2 = dwarf_whatform(stmt_attr, &form2, errp);
            if (r2 == DW_DLV_OK && form2 != form) {
                fprintf(stderr,
                    "[oracle:whatform_unstable] form %u != %u\n",
                    (unsigned)form, (unsigned)form2);
                abort();
            }
            if (r2 == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
        }
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
    }

    dwarf_dealloc(dbg, stmt_attr, DW_DLA_ATTR);

    /* Anchored call: drive the same die through dwarf_srcfiles -> the
       line-table header reader -> operandmismatch. */
    consume_srcfiles(dbg, die, errp);
    if (errp && *errp) { dwarf_dealloc_error(dbg, *errp); *errp = 0; }
}

/* Recursively walk a die and its siblings/children so every CU-level
   die with a stmt_list form gets routed through probe_stmt_list. */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die,
    Dwarf_Bool is_info, int depth, Dwarf_Error *errp)
{
    Dwarf_Die cur = in_die;
    if (depth > 8) {
        return;
    }
    for (;;) {
        Dwarf_Die sib = 0;
        Dwarf_Die child = 0;
        int cres;

        probe_stmt_list(dbg, cur, errp);

        cres = dwarf_child(cur, &child, errp);
        if (cres == DW_DLV_OK && child) {
            walk_dies(dbg, child, is_info, depth + 1, errp);
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
        } else if (cres == DW_DLV_ERROR && errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
        }

        cres = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
        if (cur != in_die) {
            dwarf_dealloc(dbg, cur, DW_DLA_DIE);
        }
        if (cres != DW_DLV_OK || !sib) {
            if (cres == DW_DLV_ERROR && errp && *errp) {
                dwarf_dealloc_error(dbg, *errp);
                *errp = 0;
            }
            break;
        }
        cur = sib;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res;

    if (size == 0) {
        return 0;
    }

    /* Same bytes->file mapping as the reference harness so the recorded
       PoC remains a valid seed. */
    sprintf(filename, "/tmp/libfuzzer_h4.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            /* dbg may not be valid; best-effort dealloc only if set. */
            if (dbg) {
                dwarf_dealloc_error(dbg, error);
            }
        }
        close(fuzz_fd);
        unlink(filename);
        if (dbg) {
            dwarf_finish(dbg);
        }
        return 0;
    }

    /* Iterate over all CUs (both .debug_info and .debug_types forms via
       is_info toggling) so alternate stmt_list forms in any unit are
       resolved and routed into dwarf_srcfiles. */
    {
        Dwarf_Bool is_info;
        for (is_info = 1; ; is_info = 0) {
            for (;;) {
                Dwarf_Unsigned cu_header_length = 0;
                Dwarf_Half version_stamp = 0;
                Dwarf_Off abbrev_offset = 0;
                Dwarf_Half address_size = 0;
                Dwarf_Half length_size = 0;
                Dwarf_Half extension_size = 0;
                Dwarf_Sig8 type_signature;
                Dwarf_Unsigned typeoffset = 0;
                Dwarf_Unsigned next_cu_header_offset = 0;
                Dwarf_Half header_cu_type = 0;
                Dwarf_Die cu_die = 0;
                int cres;

                memset(&type_signature, 0, sizeof(type_signature));

                cres = dwarf_next_cu_header_d(dbg, is_info,
                    &cu_header_length, &version_stamp, &abbrev_offset,
                    &address_size, &length_size, &extension_size,
                    &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
                if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                    break;
                }
                if (cres != DW_DLV_OK) {
                    break; /* DW_DLV_NO_ENTRY: done with this section */
                }

                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK && cu_die) {
                    walk_dies(dbg, cu_die, is_info, 0, errp);
                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                } else if (cres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }
            }
            if (is_info == 0) {
                break;
            }
        }
    }

    if (error) {
        dwarf_dealloc_error(dbg, error);
        error = 0;
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}