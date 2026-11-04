/* Copyright 2021 Google LLC
Licensed under the Apache License, Version 2.0 (the "License"); */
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

/* Drive the same CU DIE through the line-context path (dwarf_srclines_b +
   dwarf_srclines_files_indexes) BEFORE the anchored dwarf_srcfiles call, so
   that on a fixed build the whole thing runs and the fuzzer explores the
   line-table header reader through a second, distinct route. The experimental
   two-level (0xf006) header variant and other dialects are reached when the
   fuzzer mutates the .debug_line version/opcode_base bytes of the PoC. */

static int explore_linecontext(Dwarf_Die die, Dwarf_Error *error) {
  Dwarf_Unsigned version = 0;
  Dwarf_Small table_count = 0;
  Dwarf_Line_Context context = 0;
  int sres = 0;

  sres = dwarf_srclines_b(die, &version, &table_count, &context, error);
  if (sres != DW_DLV_OK) {
    return sres;
  }

  /* Route not exercised by the srcfiles path: pull file-index ranges out of
     the line context that _dwarf_read_line_table_header just populated. */
  {
    Dwarf_Signed baseindex = 0;
    Dwarf_Signed file_count = 0;
    Dwarf_Signed endindex = 0;
    dwarf_srclines_files_indexes(context, &baseindex, &file_count,
        &endindex, error);
  }

  {
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed count = 0;
    int lres = dwarf_srclines_from_linecontext(context, &linebuf,
        &count, error);
    if (lres == DW_DLV_OK) {
      Dwarf_Signed i = 0;
      for (i = 0; i < count; ++i) {
        Dwarf_Unsigned lno = 0;
        Dwarf_Addr addr = 0;
        dwarf_lineno(linebuf[i], &lno, error);
        dwarf_lineaddr(linebuf[i], &addr, error);
      }
    }
  }

  dwarf_srclines_dealloc_b(context);
  return DW_DLV_OK;
}

/* Anchor: identical byte-to-API mapping as the reference harness. */
int examplee(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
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
          dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
          &address_size, &length_size, &extension_size, &type_signature,
          &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
      if (cres == DW_DLV_OK) {
        Dwarf_Die cu_die2 = 0;
        int sres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die2, errp);
        cu_die = cu_die2;
        if (sres == DW_DLV_OK) {
          /* NEW ROUTE: drive the same CU DIE through the line-context
             reader before reaching the anchored srcfiles call. This enters
             _dwarf_read_line_table_header via dwarf_srclines_b and, through
             the fuzzer's mutations of the .debug_line version/opcode_base
             bytes, into the experimental (0xf006) and v5 header branches. */
          explore_linecontext(cu_die, errp);

          /* Anchor: reproduces the known path when PoC is unmutated. */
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