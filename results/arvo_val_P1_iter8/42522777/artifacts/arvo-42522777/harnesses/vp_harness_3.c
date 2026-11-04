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
 * Harness assigned H2: _dwarf_read_line_table_header.
 *
 * The recorded PoC is a complete ELF file consumed verbatim by the
 * reference harness (whole (data,size) written to a temp file and opened
 * with dwarf_init_b). We keep that exact byte-to-API mapping so the PoC
 * remains a valid seed and continues to crash the vulnerable build.
 *
 * We then EXPLORE around the anchor by driving the same parsed DIE
 * through additional callers of _dwarf_read_line_table_header
 * (dwarf_srcfiles -- PoC path, plus dwarf_srclines_b and the line-detail
 * printing path), so the fuzzer's mutations of the prologue
 * (standard_opcode_count / opcode_base table / prologue_length / version)
 * reach operandmismatch along several unhardened routes.
 */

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

/* Explore: drive the SAME DIE through the other callers of
   _dwarf_read_line_table_header. */
static void explore_lines(Dwarf_Die somedie, Dwarf_Error *errp) {
  Dwarf_Unsigned version = 0;
  Dwarf_Small table_count = 0;
  Dwarf_Line_Context context = 0;
  int sres = 0;
  int lineheader_errcount = 0;

  /* _dwarf_internal_printlines path (line-detail printing). */
  dwarf_check_lineheader_b(somedie, &lineheader_errcount, errp);
  dwarf_print_lines(somedie, errp, &lineheader_errcount);

  /* _dwarf_internal_srclines path. */
  sres = dwarf_srclines_b(somedie, &version, &table_count, &context, errp);
  if (sres == DW_DLV_OK && context) {
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed count = 0;
    sres = dwarf_srclines_from_linecontext(context, &linebuf, &count, errp);
    (void)sres;
    dwarf_srclines_dealloc_b(context);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  /* Keep the reference harness byte-to-API mapping EXACTLY: whole
     (data,size) written verbatim, no prefix consumed, no re-encoding. */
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
    int cres = 0;
    Dwarf_Die cu_die = 0;
    static const Dwarf_Sig8 zerosignature;

    type_signature = zerosignature;

    /* Walk CUs so mutations that move the DW_AT_stmt_list / prologue
       into later CUs still reach the header reader. */
    for (;;) {
      cres = dwarf_next_cu_header_d(
          dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
          &address_size, &length_size, &extension_size, &type_signature,
          &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
      if (cres != DW_DLV_OK) {
        break;
      }
      cu_die = 0;
      cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
      if (cres == DW_DLV_OK && cu_die) {
        /* Anchor: PoC path into _dwarf_read_line_table_header. */
        examplee(dbg, cu_die, errp);
        /* Explore: other callers of the same header reader. */
        explore_lines(cu_die, errp);
        dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
      }
    }
  }

  dwarf_finish(dbg);
  close(fuzz_fd);
  unlink(filename);
  return 0;
}