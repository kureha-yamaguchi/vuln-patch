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

/* Recurse over DIE children, driving each DIE through the line-table
   header reader via two distinct public entry points:
   dwarf_srcfiles() and dwarf_srclines_b(). This opens a route that the
   accepted set does not take (child-DIE recursion + multi-CU loop before
   the anchored call) so the same untrusted .debug_line prologue fields
   (standard_opcode_count / opcode_base / prologue_length) reach
   _dwarf_read_line_table_header -> operandmismatch from several CU
   contexts and nesting depths. */

static void drive_one_die(Dwarf_Debug dbg, Dwarf_Die die)
{
    Dwarf_Error err = 0;
    int res;

    /* Route A: srcfiles (loads/parses .debug_line header for this DIE). */
    {
        char **srcfiles = 0;
        Dwarf_Signed count = 0;
        res = dwarf_srcfiles(die, &srcfiles, &count, &err);
        if (res == DW_DLV_OK) {
            Dwarf_Signed i;
            for (i = 0; i < count; ++i) {
                dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
            }
            dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }

    /* Route B: srclines_b (distinct caller of _dwarf_read_line_table_header
       via _dwarf_internal_srclines). Oracle: on success the version it
       reports must be one the header reader is allowed to accept. */
    {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        res = dwarf_srclines_b(die, &version, &table_count, &context, &err);
        if (res == DW_DLV_OK) {
            /* _dwarf_read_line_table_header only accepts versions
               2,3,4,5 and the experimental marker (0xf006). Any other
               value means a bogus header version was carried through. */
            if (version != 2 && version != 3 && version != 4 &&
                version != 5 && version != 0xf006) {
                fprintf(stderr,
                    "[oracle:lineversion] srclines returned version %llu "
                    "that the header reader must not accept\n",
                    (unsigned long long)version);
                abort();
            }
            dwarf_srclines_dealloc_b(context);
        } else if (res == DW_DLV_ERROR) {
            dwarf_dealloc_error(dbg, err);
            err = 0;
        }
    }
}

static void walk_die(Dwarf_Debug dbg, Dwarf_Die die, int depth)
{
    Dwarf_Error err = 0;
    int res;
    Dwarf_Die child = 0;

    if (depth > 6 || !die) {
        return;
    }
    drive_one_die(dbg, die);

    res = dwarf_child(die, &child, &err);
    if (res == DW_DLV_OK && child) {
        walk_die(dbg, child, depth + 1);
        dwarf_dealloc(dbg, child, DW_DLA_DIE);
    } else if (res == DW_DLV_ERROR) {
        dwarf_dealloc_error(dbg, err);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    int fuzz_fd;
    Dwarf_Debug dbg = 0;
    Dwarf_Handler errhand = 0;
    Dwarf_Ptr errarg = 0;
    Dwarf_Error *errp = 0;
    int res;

    if (size < 64) {
        return 0;
    }

    /* Same bytes-to-API mapping as the reference target: the raw input IS
       the ELF image written to a file and opened by dwarf_init_b. No
       re-encoding, so the recorded PoC stays a valid seed. */
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, 1, size, fp);
    fclose(fp);

    fuzz_fd = open(filename, O_RDONLY);
    if (fuzz_fd < 0) {
        unlink(filename);
        return 0;
    }

    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg,
        &dbg, errp);
    if (res != DW_DLV_OK) {
        close(fuzz_fd);
        unlink(filename);
        return 0;
    }

    /* Multi-CU loop: iterate every CU header, not just the first, so the
       line-table header reader is driven from distinct CU contexts
       (differing address_size, segment_selector_size, line_offset). This
       is the new route relative to the accepted single-CU harnesses. */
    {
        Dwarf_Bool is_info = 1;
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
            Dwarf_Error cuerr = 0;

            memset(&type_signature, 0, sizeof(type_signature));

            if (cu_guard++ > 64) {
                break;
            }
            res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                &version_stamp, &abbrev_offset, &address_size,
                &length_size, &extension_size, &type_signature,
                &typeoffset, &next_cu_header_offset, &header_cu_type,
                &cuerr);
            if (res == DW_DLV_NO_ENTRY) {
                /* Exhausted .debug_info; try .debug_types once. */
                if (is_info) {
                    is_info = 0;
                    cu_guard = 0;
                    continue;
                }
                break;
            }
            if (res == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, cuerr);
                break;
            }

            res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &cuerr);
            if (res == DW_DLV_OK && cu_die) {
                walk_die(dbg, cu_die, 0);
                dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
            } else if (res == DW_DLV_ERROR) {
                dwarf_dealloc_error(dbg, cuerr);
            }
        }
    }

    dwarf_finish(dbg);
    close(fuzz_fd);
    unlink(filename);
    return 0;
}