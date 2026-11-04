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

/* Swallow printf-callback output so the print-lines route runs fast and
   quiet while still driving _dwarf_internal_printlines ->
   _dwarf_read_line_table_header -> operandmismatch. */
static void quiet_printf_cb(void *userdata, const char *data) {
    (void)userdata;
    (void)data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
        Dwarf_Bool is_info = 0;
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
        int cres = 0;
        static const Dwarf_Sig8 zerosignature;

        /* Register a (silent) printf callback so that the print-lines
           route produces no stdout flood but still executes. This opens
           the _dwarf_internal_printlines caller of the line-table header
           reader -- a distinct route into operandmismatch from the
           dwarf_srcfiles path the PoC normally takes. */
        dwarf_register_printf_callback(dbg, quiet_printf_cb, 0, 0, 0);

        type_signature = zerosignature;
        cres = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (cres == DW_DLV_OK) {
            cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (cres == DW_DLV_OK) {
                Dwarf_Error lerr = 0;

                /* --- NEW ROUTE (driven BEFORE the anchored crash call) ---
                   Reach _dwarf_read_line_table_header / operandmismatch
                   through the print/check-line callers, which pass their own
                   section_length and bogus_bytes arguments. A fix placed only
                   on the dwarf_srcfiles path would not harden these. */
                int lineheader_errcount = 0;
                dwarf_check_lineheader_b(cu_die, &lineheader_errcount, &lerr);
                if (lerr) {
                    dwarf_dealloc_error(dbg, lerr);
                    lerr = 0;
                }
                dwarf_print_lines(cu_die, &lerr, &lineheader_errcount);
                if (lerr) {
                    dwarf_dealloc_error(dbg, lerr);
                    lerr = 0;
                }

                /* --- NEW ROUTE via the srclines_b line-context ---
                   _dwarf_internal_srclines is a sibling caller of
                   _dwarf_read_line_table_header; it reaches operandmismatch
                   independently of dwarf_srcfiles. Capture the version it
                   reports from the parsed header for a metamorphic check. */
                Dwarf_Unsigned ver_from_srclines = 0;
                Dwarf_Small table_count = 0;
                Dwarf_Line_Context lc = 0;
                int have_srclines_ver = 0;
                int sres = dwarf_srclines_b(cu_die, &ver_from_srclines,
                    &table_count, &lc, &lerr);
                if (sres == DW_DLV_OK) {
                    have_srclines_ver = 1;
                    if (lc) {
                        dwarf_srclines_dealloc_b(lc);
                        lc = 0;
                    }
                } else if (lerr) {
                    dwarf_dealloc_error(dbg, lerr);
                    lerr = 0;
                }

                /* --- ANCHOR: the exact byte-to-API mapping of the
                   reference harness. The recorded PoC crashes here in
                   operandmismatch on the vulnerable build. --- */
                Dwarf_Signed count = 0;
                char **srcfiles = 0;
                int fres = dwarf_srcfiles(cu_die, &srcfiles, &count, &lerr);
                if (fres == DW_DLV_OK) {
                    Dwarf_Signed i = 0;
                    for (i = 0; i < count; ++i) {
                        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                    }
                    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
                } else if (lerr) {
                    dwarf_dealloc_error(dbg, lerr);
                    lerr = 0;
                }

                /* --- METAMORPHIC ORACLE ---
                   Re-parse the same line table header via a fresh
                   srclines context and compare the reported version with
                   the earlier one. Both come from the same underlying
                   _dwarf_read_line_table_header over the same bytes, so a
                   correct implementation must report an identical version
                   on both reads of an unchanged section. A disagreement
                   means the header reader interpreted the same bytes
                   inconsistently (a sign of out-of-bounds / uninitialised
                   reads of the controlling fields). */
                if (have_srclines_ver) {
                    Dwarf_Unsigned ver2 = 0;
                    Dwarf_Small tc2 = 0;
                    Dwarf_Line_Context lc2 = 0;
                    int sres2 = dwarf_srclines_b(cu_die, &ver2, &tc2, &lc2,
                        &lerr);
                    if (sres2 == DW_DLV_OK) {
                        if (ver2 != ver_from_srclines) {
                            fprintf(stderr,
                                "[oracle:line-version-stable] "
                                "same CU line header parsed to differing "
                                "versions %llu vs %llu\n",
                                (unsigned long long)ver_from_srclines,
                                (unsigned long long)ver2);
                            abort();
                        }
                        if (lc2) {
                            dwarf_srclines_dealloc_b(lc2);
                            lc2 = 0;
                        }
                    } else if (lerr) {
                        dwarf_dealloc_error(dbg, lerr);
                        lerr = 0;
                    }
                }

                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (errp) {
                /* nothing */
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}