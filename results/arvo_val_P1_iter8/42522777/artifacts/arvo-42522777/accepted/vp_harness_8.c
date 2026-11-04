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

/*
 * H4: reach operandmismatch / _dwarf_read_line_table_header via the
 * line-detail PRINTING path (_dwarf_internal_printlines), a caller
 * distinct from dwarf_srcfiles.  dwarf_print_lines() routes into
 * _dwarf_internal_printlines(die, ..., only_line_header=0), which calls
 * _dwarf_read_line_table_header -> operandmismatch with an untrusted
 * standard_opcode_count.  We drive the PoC bytes through that path first,
 * then (on the fixed build, where the overflow is gone) also exercise
 * dwarf_check_lineheader_b as a second line-header route.
 *
 * Anchor: same ELF-file-on-disk, same (data,size) mapping as the
 * reference fuzz_srcfiles.c, so the recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, 1, size, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc(dbg, error, DW_DLA_ERROR);
        }
        dwarf_finish(dbg);
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Walk CUs and drive each CU DIE through the line-printing route. */
    Dwarf_Bool is_info = 0;
    int cu_loops = 0;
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

        memset(&type_signature, 0, sizeof(type_signature));

        if (++cu_loops > 64) {
            break;
        }

        res = dwarf_next_cu_header_d(dbg, is_info,
            &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size,
            &type_signature, &typeoffset, &next_cu_header_offset,
            &header_cu_type, errp);
        if (res == DW_DLV_ERROR) {
            if (error) {
                dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                error = 0;
            }
            break;
        }
        if (res == DW_DLV_NO_ENTRY) {
            break;
        }

        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res != DW_DLV_OK) {
            if (res == DW_DLV_ERROR && error) {
                dwarf_dealloc(dbg, error, DW_DLA_ERROR);
                error = 0;
            }
            continue;
        }

        /*
         * NEW ROUTE: line-detail PRINTING into _dwarf_internal_printlines
         * (only_line_header == 0), which re-reads the line-table header
         * (standard_opcode_count) and calls operandmismatch.  This is a
         * caller of _dwarf_read_line_table_header distinct from
         * dwarf_srcfiles -> the H4 unhardened path.
         */
        {
            int print_errcount = 0;
            Dwarf_Error perr = 0;
            int pres = dwarf_print_lines(cu_die, &perr, &print_errcount);
            if (pres == DW_DLV_ERROR && perr) {
                dwarf_dealloc(dbg, perr, DW_DLA_ERROR);
            }
        }

        /*
         * Second line-header route not driven before this call set:
         * dwarf_check_lineheader_b also reaches the line-table header
         * reader via a separate entry.
         */
        {
            int check_errcount = 0;
            Dwarf_Error cerr = 0;
            int cres = dwarf_check_lineheader_b(cu_die, &check_errcount,
                &cerr);
            if (cres == DW_DLV_ERROR && cerr) {
                dwarf_dealloc(dbg, cerr, DW_DLA_ERROR);
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}