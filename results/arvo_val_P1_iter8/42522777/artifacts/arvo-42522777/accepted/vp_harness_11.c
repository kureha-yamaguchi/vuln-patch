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
 * H5 route: reach operandmismatch / _dwarf_read_line_table_header via
 * _dwarf_internal_srclines rather than dwarf_srcfiles.
 *
 * The reference harness writes the raw (data,size) bytes to a temp file and
 * hands the file to dwarf_init_b. We keep that exact byte-to-API mapping so
 * the recorded PoC remains a valid seed, then diverge by driving the same
 * parsed DIE through the srclines family (dwarf_srclines_b ->
 * dwarf_srclines_from_linecontext -> dwarf_srclines_two_level_from_linecontext)
 * which enters _dwarf_internal_srclines, a caller of
 * _dwarf_read_line_table_header NOT reached by the accepted srcfiles route.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  /* SAME byte-to-API mapping as the reference harness: raw bytes, no prefix. */
  fwrite(data, size, 1, fp);
  fclose(fp);

  Dwarf_Debug dbg = 0;
  int fuzz_fd = -1;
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
  if (res != DW_DLV_OK) {
    if (res == DW_DLV_ERROR && error) {
      dwarf_dealloc_error(dbg, error);
      error = 0;
    }
    close(fuzz_fd);
    unlink(filename);
    return 0;
  }

  {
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

    /* Iterate CUs so multiple DW_AT_stmt_list offsets get driven. */
    while ((cres = dwarf_next_cu_header_d(
                dbg, is_info, &cu_header_length, &version_stamp,
                &abbrev_offset, &address_size, &length_size, &extension_size,
                &type_signature, &typeoffset, &next_cu_header_offset,
                &header_cu_type, errp)) == DW_DLV_OK) {

      cu_die = 0;
      cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
      if (cres != DW_DLV_OK) {
        if (cres == DW_DLV_ERROR && error) {
          dwarf_dealloc_error(dbg, error);
          error = 0;
        }
        continue;
      }

      /* ---- H5 ROUTE: _dwarf_internal_srclines via srclines family ---- */
      {
        Dwarf_Unsigned version = 0;
        Dwarf_Small table_count = 0;
        Dwarf_Line_Context context = 0;
        int sres = 0;

        sres = dwarf_srclines_b(cu_die, &version, &table_count, &context,
                                errp);
        if (sres == DW_DLV_OK && context) {
          Dwarf_Line *linebuf = 0;
          Dwarf_Signed linecount = 0;
          int fres = 0;

          /* single-level line buffer from the context */
          fres = dwarf_srclines_from_linecontext(context, &linebuf,
                                                 &linecount, errp);
          if (fres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
          }

          /* two-level variant: another distinct internal path */
          {
            Dwarf_Line *linebuf2 = 0;
            Dwarf_Signed linecount2 = 0;
            Dwarf_Line *linebuf_actuals = 0;
            Dwarf_Signed linecount_actuals = 0;
            int tres = dwarf_srclines_two_level_from_linecontext(
                context, &linebuf2, &linecount2, &linebuf_actuals,
                &linecount_actuals, errp);
            if (tres == DW_DLV_ERROR && error) {
              dwarf_dealloc_error(dbg, error);
              error = 0;
            }
          }

          /* exercise file-index accessor which walks header-built arrays */
          {
            Dwarf_Signed baseindex = 0;
            Dwarf_Signed file_count = 0;
            Dwarf_Signed endindex = 0;
            int ires = dwarf_srclines_files_indexes(
                context, &baseindex, &file_count, &endindex, errp);
            if (ires == DW_DLV_ERROR && error) {
              dwarf_dealloc_error(dbg, error);
              error = 0;
            }
          }

          dwarf_srclines_dealloc_b(context);
          context = 0;
        } else {
          if (sres == DW_DLV_ERROR && error) {
            dwarf_dealloc_error(dbg, error);
            error = 0;
          }
          if (context) {
            dwarf_srclines_dealloc_b(context);
            context = 0;
          }
        }
      }

      dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
      cu_die = 0;
    }

    if (cres == DW_DLV_ERROR && error) {
      dwarf_dealloc_error(dbg, error);
      error = 0;
    }
  }

  dwarf_finish(dbg);
  close(fuzz_fd);
  unlink(filename);
  return 0;
}