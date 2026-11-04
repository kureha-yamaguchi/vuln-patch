/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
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

/*
 * H5: operandmismatch loop guard 'i > table_length' instead of '>='.
 *
 * Route: exactly the reference-harness byte-to-API mapping for the PoC
 * (write the fuzz bytes verbatim to a temp file, dwarf_init_b,
 * dwarf_next_cu_header_d, dwarf_siblingof_b, then dwarf_srcfiles on the
 * CU DIE), so the recorded PoC still reaches the crash site unchanged.
 *
 * NEW ROUTE additions (not called by the accepted harness set in the way
 * that drives these bytes first):
 *   - dwarf_srclines_b / dwarf_srclines_from_linecontext right after,
 *     exercising the _dwarf_internal_srclines caller of
 *     _dwarf_read_line_table_header and hence operandmismatch along a
 *     different caller than dwarf_srcfiles.
 *
 * We keep the PoC mapping identical (data,size written as-is, no prefix
 * consumed) so the seed replay still triggers; exploration happens after.
 */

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
    static const Dwarf_Sig8 zerosignature;

    type_signature = zerosignature;

    res = dwarf_next_cu_header_d(
        dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
        &address_size, &length_size, &extension_size, &type_signature,
        &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
    if (res == DW_DLV_OK) {
      res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
      if (res == DW_DLV_OK) {
        /* ANCHOR: same call path as the reference harness / PoC.
           This drives _dwarf_read_line_table_header -> operandmismatch
           with the opcode_base taken verbatim from the fuzzed .debug_line. */
        Dwarf_Signed count = 0;
        char **srcfiles = 0;
        Dwarf_Error srcerr = 0;
        int sres = dwarf_srcfiles(cu_die, &srcfiles, &count, &srcerr);
        if (sres == DW_DLV_OK) {
          Dwarf_Signed i = 0;
          for (i = 0; i < count; ++i) {
            dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
          }
          dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
        } else if (sres == DW_DLV_ERROR && srcerr) {
          dwarf_dealloc_error(dbg, srcerr);
          srcerr = 0;
        }

        /* NEW ROUTE: _dwarf_internal_srclines caller of the same header
           reader. If the fix only hardened the dwarf_srcfiles path this
           re-enters operandmismatch through a different caller. */
        {
          Dwarf_Unsigned lversion = 0;
          Dwarf_Small table_count = 0;
          Dwarf_Line_Context lcontext = 0;
          Dwarf_Error lerr = 0;
          int lres = dwarf_srclines_b(cu_die, &lversion, &table_count,
                                      &lcontext, &lerr);
          if (lres == DW_DLV_OK && lcontext) {
            Dwarf_Line *linebuf = 0;
            Dwarf_Signed linecount = 0;
            Dwarf_Error l2 = 0;
            int r2 = dwarf_srclines_from_linecontext(lcontext, &linebuf,
                                                     &linecount, &l2);
            if (r2 == DW_DLV_ERROR && l2) {
              dwarf_dealloc_error(dbg, l2);
            }
            dwarf_srclines_dealloc_b(lcontext);
          } else if (lres == DW_DLV_ERROR && lerr) {
            dwarf_dealloc_error(dbg, lerr);
          }
        }

        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
      }
    }
  }

  dwarf_finish(dbg);
  close(fuzz_fd);
  unlink(filename);
  return 0;
}