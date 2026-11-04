#include "dwarf.h"
#include "libdwarf.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* quiet printf callback so dwarf_print_lines stays silent and fast */
static void quiet_printf_cb(void *user, const char *data) {
    (void)user;
    (void)data;
}

static void drive_die_printcheck(Dwarf_Debug dbg, Dwarf_Die die) {
    Dwarf_Error err = 0;
    int check_errcount = 0;
    int print_errcount = 0;
    int cres = DW_DLV_ERROR;
    int pres = DW_DLV_ERROR;

    /* H2 route: _dwarf_internal_printlines via dwarf_check_lineheader_b
       and dwarf_print_lines. Both run _dwarf_read_line_table_header and
       reach operandmismatch along a path with its own section_length /
       bogus_bytes args that a fix on dwarf_srcfiles would not protect. */
    cres = dwarf_check_lineheader_b(die, &check_errcount, &err);
    if (err) {
        dwarf_dealloc_error(dbg, err);
        err = 0;
    }

    pres = dwarf_print_lines(die, &err, &print_errcount);
    if (err) {
        dwarf_dealloc_error(dbg, err);
        err = 0;
    }

    /* Metamorphic oracle: both of these public entry points parse the
       exact same line-table header for the same DIE through the same
       _dwarf_read_line_table_header. For any correct implementation, if
       one of them cleanly succeeds (DW_DLV_OK) the other must not report
       a hard structural error (DW_DLV_ERROR) on the identical bytes.
       A disagreement means one caller applied a header bound the other
       did not -- precisely the kind of partial fix this analysis hunts. */
    if (cres == DW_DLV_OK && pres == DW_DLV_ERROR) {
        fprintf(stderr,
            "[oracle:lineheader-print-vs-check] check OK but print ERROR "
            "on identical line header\n");
        abort();
    }
    if (pres == DW_DLV_OK && cres == DW_DLV_ERROR) {
        fprintf(stderr,
            "[oracle:lineheader-print-vs-check] print OK but check ERROR "
            "on identical line header\n");
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res = DW_DLV_ERROR;

    if (size < 64) {
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* SAME bytes-to-input mapping as the reference harness: the raw
       (data,size) is the ELF container; the fuzzer owns the
       .debug_line header bytes inside it. No re-encoding. */
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd < 0) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, &error);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* keep output quiet; this is the print path */
    dwarf_register_printf_callback(dbg, quiet_printf_cb);

    /* New route vs the reference harness: iterate ALL CU headers and,
       for each, walk the sibling chain of DIEs, driving the print/check
       line-header path on every DIE. The reference harness only touches
       the first CU's first sibling. */
    {
        int cu_count = 0;
        for (;;) {
            Dwarf_Bool is_info = 1;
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
            int ncres = DW_DLV_ERROR;
            Dwarf_Die cur_die = 0;

            memset(&type_signature, 0, sizeof(type_signature));

            ncres = dwarf_next_cu_header_d(dbg, is_info,
                &cu_header_length, &version_stamp, &abbrev_offset,
                &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, &error);
            if (ncres == DW_DLV_ERROR) {
                if (error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                break;
            }
            if (ncres == DW_DLV_NO_ENTRY) {
                break;
            }

            /* get the CU DIE (first sibling at top level) */
            {
                int sres = dwarf_siblingof_b(dbg, NULL, is_info,
                    &cur_die, &error);
                if (sres == DW_DLV_ERROR && error) {
                    dwarf_dealloc_error(dbg, error);
                    error = 0;
                }
                if (sres != DW_DLV_OK) {
                    cur_die = 0;
                }
            }

            /* walk sibling chain of top-level DIEs for this CU */
            {
                int sib_guard = 0;
                while (cur_die && sib_guard < 256) {
                    Dwarf_Die next_die = 0;
                    int nres = DW_DLV_ERROR;

                    /* drive H2 print/check route + oracle on this DIE */
                    drive_die_printcheck(dbg, cur_die);

                    /* also exercise dwarf_srcfiles so the same header is
                       parsed through its dwarf_srcfiles caller too, but
                       the NEW route (print/check) runs first above */
                    {
                        Dwarf_Signed scount = 0;
                        char **srcfiles = 0;
                        Dwarf_Signed k = 0;
                        int fres = dwarf_srcfiles(cur_die, &srcfiles,
                            &scount, &error);
                        if (fres == DW_DLV_OK) {
                            for (k = 0; k < scount; ++k) {
                                dwarf_dealloc(dbg, srcfiles[k],
                                    DW_DLA_STRING);
                            }
                            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                        } else if (fres == DW_DLV_ERROR && error) {
                            dwarf_dealloc_error(dbg, error);
                            error = 0;
                        }
                    }

                    nres = dwarf_siblingof_b(dbg, cur_die, is_info,
                        &next_die, &error);
                    dwarf_dealloc(dbg, cur_die, DW_DLA_DIE);
                    cur_die = 0;

                    if (nres == DW_DLV_ERROR) {
                        if (error) {
                            dwarf_dealloc_error(dbg, error);
                            error = 0;
                        }
                        break;
                    }
                    if (nres != DW_DLV_OK) {
                        break;
                    }
                    cur_die = next_die;
                    ++sib_guard;
                }
                if (cur_die) {
                    dwarf_dealloc(dbg, cur_die, DW_DLA_DIE);
                    cur_die = 0;
                }
            }

            ++cu_count;
            if (cu_count > 64) {
                break;
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}