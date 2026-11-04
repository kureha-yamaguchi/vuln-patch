/* H7 harness: reach dwarf_srcfiles / _dwarf_read_line_table_header / operandmismatch
   via the .debug_macinfo route (dwarf_get_macro_details on DW_AT_macro_info),
   while preserving the reference harness byte-to-API mapping for the PoC. */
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

/* Keep the same examplee as the reference harness: it calls dwarf_srcfiles,
   which is the anchored route into _dwarf_read_line_table_header/operandmismatch. */
static int examplee(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = 0;

    res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* NEW ROUTE: drive the CU through the macinfo API before the anchored call.
   dwarf_get_macro_details re-enters the macinfo code (print_macinfo_by_offset
   is the sibling site that calls dwarf_srcfiles and inherits the same
   unbounded opcode_base line-table-header read). We harvest a macinfo offset
   from DW_AT_macro_info on the CU DIE and feed the fuzz-controlled value to
   dwarf_get_macro_details so libFuzzer mutations can exercise the macinfo
   header/line-table layout. */
static void drive_macinfo_route(Dwarf_Debug dbg, Dwarf_Die cu_die,
    Dwarf_Unsigned extra_offset) {
    Dwarf_Error merr = 0;
    Dwarf_Attribute macattr = 0;
    Dwarf_Half form = 0;
    Dwarf_Unsigned macro_offset = 0;
    Dwarf_Signed count = 0;
    Dwarf_Macro_Details *details = 0;
    Dwarf_Unsigned max = 0; /* 0 == no limit */
    int res = 0;

    /* Try DW_AT_macro_info (DWARF2-4 .debug_macinfo) on the CU DIE. */
    res = dwarf_attr(cu_die, DW_AT_macro_info, &macattr, &merr);
    if (res == DW_DLV_OK && macattr) {
        Dwarf_Half wf = 0;
        if (dwarf_whatform(macattr, &wf, &merr) == DW_DLV_OK) {
            form = wf;
            if (form == DW_FORM_data4 || form == DW_FORM_data8 ||
                form == DW_FORM_sec_offset || form == DW_FORM_udata) {
                Dwarf_Off off = 0;
                if (dwarf_global_formref(macattr, &off, &merr) == DW_DLV_OK) {
                    macro_offset = (Dwarf_Unsigned)off;
                }
            }
        }
        dwarf_dealloc(dbg, macattr, DW_DLA_ATTR);
        if (merr) { dwarf_dealloc_error(dbg, merr); merr = 0; }
    } else {
        if (merr) { dwarf_dealloc_error(dbg, merr); merr = 0; }
    }

    /* First, drive the macinfo route with the real offset from the CU DIE.
       This re-enters the macinfo decoding code which internally reaches
       dwarf_srcfiles / line-table header parsing for the same CU. */
    count = 0; details = 0;
    res = dwarf_get_macro_details(dbg, macro_offset, max, &count, &details, &merr);
    if (res == DW_DLV_OK && details) {
        dwarf_dealloc(dbg, details, DW_DLA_STRING);
    }
    if (merr) { dwarf_dealloc_error(dbg, merr); merr = 0; }

    /* Then drive it with a fuzz-controlled offset (NOT clamped), so mutations
       can place the macinfo/line-table read anywhere in the section and
       exercise the same unbounded-header assumption from this entry point. */
    count = 0; details = 0;
    res = dwarf_get_macro_details(dbg, extra_offset, max, &count, &details, &merr);
    if (res == DW_DLV_OK && details) {
        dwarf_dealloc(dbg, details, DW_DLA_STRING);
    }
    if (merr) { dwarf_dealloc_error(dbg, merr); merr = 0; }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    Dwarf_Unsigned fuzz_offset = 0;

    /* Carve a fuzz-controlled macinfo offset from the tail of the input.
       We must NOT consume a prefix: the PoC bytes must still reach the API
       exactly as the reference harness feeds them. So we read the offset from
       the final 8 bytes (if present) without altering what is written to the
       file. */
    if (size >= 8) {
        const uint8_t *p = data + size - 8;
        fuzz_offset =
            ((Dwarf_Unsigned)p[0]) |
            ((Dwarf_Unsigned)p[1] << 8) |
            ((Dwarf_Unsigned)p[2] << 16) |
            ((Dwarf_Unsigned)p[3] << 24) |
            ((Dwarf_Unsigned)p[4] << 32) |
            ((Dwarf_Unsigned)p[5] << 40) |
            ((Dwarf_Unsigned)p[6] << 48) |
            ((Dwarf_Unsigned)p[7] << 56);
    }

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    /* SAME byte-to-API mapping as the reference harness: whole input, no
       length prefix, no re-encoding. */
    fwrite(data, size, 1, fp);
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd != -1) {
        res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
            &dbg, errp);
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
            int cres = 0;
            Dwarf_Die cu_die = 0;
            static const Dwarf_Sig8 zerosignature;

            type_signature = zerosignature;
            cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size,
                &extension_size, &type_signature, &typeoffset,
                &next_cu_header_offset, &header_cu_type, errp);
            if (cres == DW_DLV_OK) {
                cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
                if (cres == DW_DLV_OK) {
                    /* NEW ROUTE FIRST: drive the macinfo/line-table parse
                       through dwarf_get_macro_details (the print_macinfo
                       sibling path) before the anchored dwarf_srcfiles call.
                       On the fixed build this whole route runs; on the
                       vulnerable build either this or the anchored call
                       reaches operandmismatch. */
                    drive_macinfo_route(dbg, cu_die, fuzz_offset);

                    /* Anchored route (reference mapping) into
                       _dwarf_read_line_table_header / operandmismatch. */
                    examplee(dbg, cu_die, errp);

                    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
                }
            }
        }
    }
    free(errp);
    dwarf_finish(dbg);
    if (fuzz_fd != -1) {
        close(fuzz_fd);
    }
    unlink(filename);
    return 0;
}