/* H6: reach _dwarf_read_line_table_header / operandmismatch via the
   DWARF5 .debug_macro context path (dwarf_get_macro_context -> dwarf_srcfiles).
   New route: dwarf_get_macro_context / dwarf_get_macro_op /
   dwarf_dealloc_macro_context are not called by any accepted harness. */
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

/* Drive a single CU DIE through the macro-context API, which internally
   re-enters dwarf_srcfiles -> _dwarf_read_line_table_header ->
   operandmismatch when the CU carries DW_AT_macros / DW_AT_GNU_macros. */
static void drive_macro_context(Dwarf_Die cu_die, Dwarf_Error *errp)
{
    Dwarf_Unsigned version = 0;
    Dwarf_Macro_Context macro_context = 0;
    Dwarf_Unsigned macro_unit_offset = 0;
    Dwarf_Unsigned number_of_ops = 0;
    Dwarf_Unsigned ops_total_byte_len = 0;
    int res = 0;

    /* Primary route: whole-CU macro context (offset not specified). */
    res = dwarf_get_macro_context(cu_die, &version, &macro_context,
        &macro_unit_offset, &number_of_ops, &ops_total_byte_len, errp);
    if (res == DW_DLV_OK && macro_context) {
        Dwarf_Unsigned k = 0;
        for (k = 0; k < number_of_ops; ++k) {
            Dwarf_Unsigned op_start_section_offset = 0;
            Dwarf_Half macro_operator = 0;
            Dwarf_Half forms_count = 0;
            const Dwarf_Small *formcode_array = 0;
            int ores = dwarf_get_macro_op(macro_context, k,
                &op_start_section_offset, &macro_operator,
                &forms_count, &formcode_array, errp);
            if (ores != DW_DLV_OK) {
                break;
            }
        }
        dwarf_dealloc_macro_context(macro_context);
        macro_context = 0;
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(0, *errp);
        *errp = 0;
    }

    /* Secondary route: offset-specified macro context, exercising the
       other _dwarf_internal_macro_context entry (offset_specified=TRUE). */
    version = 0;
    macro_context = 0;
    macro_unit_offset = 0;
    number_of_ops = 0;
    ops_total_byte_len = 0;
    res = dwarf_get_macro_context_by_offset(cu_die, 0, &version,
        &macro_context, &number_of_ops, &ops_total_byte_len, errp);
    if (res == DW_DLV_OK && macro_context) {
        dwarf_dealloc_macro_context(macro_context);
        macro_context = 0;
    } else if (res == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(0, *errp);
        *errp = 0;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = -1;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error error = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        if (res == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        dwarf_finish(dbg);
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Walk every CU so mutated inputs with a CU past the first still
       reach the macro/line-header parse. */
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
        Dwarf_Die cu_die = 0;
        int cres = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        cres = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
            &version_stamp, &abbrev_offset, &address_size, &length_size,
            &extension_size, &type_signature, &typeoffset,
            &next_cu_header_offset, &header_cu_type, errp);
        if (cres == DW_DLV_ERROR) {
            if (error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            break;
        }
        if (cres != DW_DLV_OK) {
            /* NO_ENTRY: no more CUs. */
            break;
        }

        cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (cres != DW_DLV_OK) {
            if (cres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
            /* Continue to next CU header. */
            continue;
        }

        /* NEW ROUTE: enter the region through the macro-context API,
           which internally calls dwarf_srcfiles on the CU DIE. */
        drive_macro_context(cu_die, errp);

        /* Also drive the direct srcfiles path so that, on the fixed
           build, both routes feed the fuzzer from the same parsed CU. */
        {
            Dwarf_Signed count = 0;
            char **srcfiles = 0;
            int sres = dwarf_srcfiles(cu_die, &srcfiles, &count, errp);
            if (sres == DW_DLV_OK) {
                Dwarf_Signed i = 0;
                for (i = 0; i < count; ++i) {
                    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
                }
                dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
            } else if (sres == DW_DLV_ERROR && error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        cu_die = 0;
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