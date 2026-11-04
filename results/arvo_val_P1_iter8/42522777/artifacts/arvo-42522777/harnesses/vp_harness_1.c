/* H2: _dwarf_read_line_table_header — drive dwarf_srcfiles / dwarf_srclines_b
 * so the untrusted standard_opcode_count (check_count) feeds operandmismatch
 * against a short opcode-length table.
 *
 * Anchor: keep the reference harness's bytes->API mapping exactly
 * (write (data,size) to a temp file, dwarf_init_b, next_cu_header, siblingof,
 *  dwarf_srcfiles). The PoC remains a valid seed.
 *
 * Explore: after the srcfiles path, also drive the SAME parsed DIE through
 * dwarf_srclines_b / dwarf_srclines_from_linecontext, which reaches
 * _dwarf_read_line_table_header via _dwarf_internal_srclines — a distinct
 * unhardened caller feeding the same check_count into operandmismatch.
 *
 * We do NOT re-encode or carve the prologue ourselves: the .debug_line
 * prologue fields (version, prologue_length, opcode_base,
 * standard_opcode_count) live inside the ELF payload, so letting libFuzzer
 * mutate (data,size) directly varies exactly those controlling fields while
 * the seed keeps the v2/v4 dialect the PoC established.
 */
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

static int drive_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *error) {
    Dwarf_Signed count = 0;
    char **srcfiles = 0;
    Dwarf_Signed i = 0;
    int res = dwarf_srcfiles(die, &srcfiles, &count, error);
    if (res != DW_DLV_OK) {
        return res;
    }
    for (i = 0; i < count; ++i) {
        dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
    }
    dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
    return DW_DLV_OK;
}

/* Reach _dwarf_read_line_table_header via a different caller
 * (_dwarf_internal_srclines) feeding the same untrusted opcode count into
 * operandmismatch. */
static void drive_srclines(Dwarf_Die die, Dwarf_Error *error) {
    Dwarf_Unsigned version = 0;
    Dwarf_Small table_count = 0;
    Dwarf_Line_Context context = 0;
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed count = 0;
    int sres;

    sres = dwarf_srclines_b(die, &version, &table_count, &context, error);
    if (sres != DW_DLV_OK) {
        return;
    }
    sres = dwarf_srclines_from_linecontext(context, &linebuf, &count, error);
    (void)sres;
    dwarf_srclines_dealloc_b(context);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    if (size) {
        fwrite(data, size, 1, fp);
    }
    fclose(fp);

    Dwarf_Debug dbg = 0;
    int fuzz_fd = 0;
    int res = DW_DLV_ERROR;
    Dwarf_Error error = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = &error;

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd == -1) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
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
        static const Dwarf_Sig8 zerosignature;
        int cres;

        type_signature = zerosignature;

        /* Walk CUs so any CU's DIE can hand us a DW_AT_stmt_list whose
         * line_offset lands on a mutated prologue. */
        while ((cres = dwarf_next_cu_header_d(
                    dbg, is_info, &cu_header_length, &version_stamp,
                    &abbrev_offset, &address_size, &length_size,
                    &extension_size, &type_signature, &typeoffset,
                    &next_cu_header_offset, &header_cu_type, errp)) ==
               DW_DLV_OK) {
            Dwarf_Die cu_die = 0;
            int sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
            if (sres == DW_DLV_OK && cu_die) {
                /* Anchor path (PoC): dwarf_srcfiles ->
                 * _dwarf_read_line_table_header -> operandmismatch. */
                drive_srcfiles(dbg, cu_die, errp);
                /* Sibling caller path: _dwarf_internal_srclines reaching
                 * the same header reader / operandmismatch. */
                drive_srclines(cu_die, errp);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            }
            if (error) {
                dwarf_dealloc_error(dbg, error);
                error = 0;
            }
        }
        if (error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
        }
        dwarf_finish(dbg);
    } else if (error) {
        /* dbg may be invalid on failed init; free the error if produced. */
        dwarf_dealloc_error(dbg, error);
    }

    close(fuzz_fd);
    unlink(filename);
    return 0;
}