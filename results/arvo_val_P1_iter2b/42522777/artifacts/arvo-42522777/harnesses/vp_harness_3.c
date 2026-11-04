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

/*
 * Route-diverse harness for the line-table header root cause.
 * Before the anchored dwarf_srcfiles() call, the same CU die is driven
 * through two other public entry points:
 *   - dwarf_print_lines()       -> _dwarf_internal_printlines
 *                                  -> _dwarf_read_line_table_header
 *   - dwarf_get_macro_context() -> _dwarf_internal_macro_context
 *                                  -> dwarf_srcfiles
 * Then it walks every CU (both .debug_types/.debug_info) rather than only
 * the first one.
 */

static void drop_err(Dwarf_Debug dbg, Dwarf_Error *err) {
  if (*err) {
    dwarf_dealloc_error(dbg, *err);
    *err = 0;
  }
}

static void do_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *err) {
  Dwarf_Signed count = 0;
  char **srcfiles = 0;
  Dwarf_Signed i = 0;
  int res = dwarf_srcfiles(die, &srcfiles, &count, err);
  if (res != DW_DLV_OK) {
    drop_err(dbg, err);
    return;
  }
  for (i = 0; i < count; ++i) {
    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
  }
  dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
}

static void probe_die(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  int errcount = 0;
  int res;

  /* New route 1: the line-table printer re-reads the header. */
  res = dwarf_print_lines(die, &err, &errcount);
  if (res == DW_DLV_ERROR) {
    drop_err(dbg, &err);
  }

  /* New route 2: macro context reads srcfiles internally. */
  {
    Dwarf_Unsigned version = 0;
    Dwarf_Macro_Context mctx = 0;
    Dwarf_Unsigned unit_off = 0;
    Dwarf_Unsigned ops_count = 0;
    Dwarf_Unsigned ops_len = 0;
    res = dwarf_get_macro_context(die, &version, &mctx, &unit_off,
                                  &ops_count, &ops_len, &err);
    if (res == DW_DLV_OK) {
      dwarf_dealloc_macro_context(mctx);
    } else if (res == DW_DLV_ERROR) {
      drop_err(dbg, &err);
    }
  }

  /* Anchor: same call as the reference harness. */
  do_srcfiles(dbg, die, &err);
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
  if (fuzz_fd != -1) {
    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg,
                       errp);
    if (res == DW_DLV_OK) {
      int pass;
      for (pass = 0; pass < 2; ++pass) {
        Dwarf_Bool is_info = (Dwarf_Bool)pass; /* 0 first, like reference */
        int cu_limit = 0;
        for (cu_limit = 0; cu_limit < 64; ++cu_limit) {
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
          Dwarf_Error err = 0;
          static const Dwarf_Sig8 zerosignature;

          type_signature = zerosignature;
          res = dwarf_next_cu_header_d(
              dbg, is_info, &cu_header_length, &version_stamp,
              &abbrev_offset, &address_size, &length_size, &extension_size,
              &type_signature, &typeoffset, &next_cu_header_offset,
              &header_cu_type, &err);
          if (res != DW_DLV_OK) {
            drop_err(dbg, &err);
            break;
          }
          res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &err);
          if (res == DW_DLV_OK) {
            probe_die(dbg, cu_die);
            dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
          } else {
            drop_err(dbg, &err);
          }
        }
      }
    }
  }
  dwarf_finish(dbg);
  if (fuzz_fd != -1) {
    close(fuzz_fd);
  }
  unlink(filename);
  return 0;
}