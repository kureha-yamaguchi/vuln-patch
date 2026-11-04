/* H2 sibling-bug harness: reach operandmismatch via _dwarf_internal_printlines.
   Route: dwarf_init_b on temp file -> dwarf_next_cu_header_d -> dwarf_siblingof_b
   -> dwarf_check_lineheader_b / dwarf_print_lines (the print/check path).
   The PoC bytes map straight to the ELF file image, exactly as the reference
   harness does, so the recorded crash seed stays valid. We diverge by driving
   the print/check callers of _dwarf_read_line_table_header rather than
   dwarf_srcfiles, so a fix that only hardens the srcfiles path is probed here. */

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

/* No-op printf callback so dwarf_print_lines stays quiet and fast. */
static void quiet_printf_callback(void *userdata, const char *data) {
    (void)userdata;
    (void)data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    FILE *fp = 0;
    int fuzz_fd = -1;
    Dwarf_Debug dbg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    int res = DW_DLV_ERROR;

    if (size < 64) {
        /* Not enough to be an ELF header worth parsing. */
        return 0;
    }

    sprintf(filename, "/tmp/libfuzzer_h2.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* Keep the PoC's bytes->file mapping identical: raw ELF image. */
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Install a no-op printf callback so the print path does no real output. */
    {
        struct Dwarf_Printf_Callback_Info_s cb;
        memset(&cb, 0, sizeof(cb));
        cb.dp_fptr = quiet_printf_callback;
        dwarf_register_printf_callback(dbg, &cb);
    }

    /* Iterate CU headers (both .debug_info and .debug_types) and drive the
       print/check callers for each CU DIE. */
    {
        Dwarf_Bool is_info = 1;
        int passes = 0;

        for (; passes < 2; ++passes) {
            int cu_guard = 0;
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
                int ncres = DW_DLV_ERROR;
                int sibres = DW_DLV_ERROR;

                memset(&type_signature, 0, sizeof(type_signature));

                if (++cu_guard > 1024) {
                    break;
                }

                ncres = dwarf_next_cu_header_d(
                    dbg, is_info, &cu_header_length, &version_stamp,
                    &abbrev_offset, &address_size, &length_size,
                    &extension_size, &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp);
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

                sibres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (sibres == DW_DLV_OK && cu_die) {
                    int lineheader_errcount = 0;
                    int print_errcount = 0;

                    /* The two print/check callers of
                       _dwarf_read_line_table_header -> operandmismatch. These
                       are the H2 route distinct from dwarf_srcfiles. */
                    dwarf_check_lineheader_b(cu_die, &lineheader_errcount, errp);
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }

                    dwarf_print_lines(cu_die, errp, &print_errcount);
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                    cu_die = 0;
                } else if (sibres == DW_DLV_ERROR) {
                    if (error) {
                        dwarf_dealloc_error(dbg, error);
                        error = 0;
                    }
                }
            }
            is_info = 0; /* second pass over .debug_types */
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}