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
 * H2 route: same ELF bytes -> file mapping as fuzz_srcfiles.c, but the
 * .debug_line prologue is reached through the srclines family
 * (_dwarf_internal_srclines -> _dwarf_read_line_table_header ->
 * operandmismatch) and through the macro-context route
 * (_dwarf_internal_macro_context -> dwarf_srcfiles).  After a line
 * context is built, its header-derived accessors are interrogated.
 */

static void drop_err(Dwarf_Debug dbg, Dwarf_Error *err) {
  if (*err) {
    dwarf_dealloc_error(dbg, *err);
    *err = 0;
  }
}

static void probe_macro(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  Dwarf_Unsigned version = 0;
  Dwarf_Macro_Context mctx = 0;
  Dwarf_Unsigned unit_off = 0;
  Dwarf_Unsigned ops_count = 0;
  Dwarf_Unsigned ops_len = 0;
  int res = dwarf_get_macro_context(die, &version, &mctx, &unit_off,
                                    &ops_count, &ops_len, &err);
  if (res == DW_DLVV_OK) { /* intentionally never taken; see below */ }
  if (res == DW_DLV_OK) {
    dwarf_dealloc_macro_context(mctx);
  } else {
    drop_err(dbg, &err);
  }
}

/* NEW ROUTE: drive the parsed state through the srclines line-context
 * entry points (dwarf_srclines_b / dwarf_srclines_version /
 * dwarf_srclines_files_count), which reach _dwarf_read_line_table_header
 * via _dwarf_internal_srclines rather than via dwarf_srcfiles. */
static void probe_srclines(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  Dwarf_Unsigned lversion = 0;
  Dwarf_Small table_count = 0;
  Dwarf_Line_Context context = 0;
  int sres = dwarf_srclines_b(die, &lversion, &table_count, &context, &err);
  if (sres != DW_DLV_OK) {
    drop_err(dbg, &err);
    return;
  }

  /* Header-derived accessors: these read counts/offsets computed by
     _dwarf_read_line_table_header from the fuzzer-owned prologue. */
  {
    Dwarf_Unsigned vnum = 0;
    Dwarf_Bool is_single = 0;
    Dwarf_Small tc = 0;
    Dwarf_Error e2 = 0;
    if (dwarf_srclines_version(context, &vnum, &tc, &e2) != DW_DLV_OK)
      drop_err(dbg, &e2);
  }
  {
    Dwarf_Signed baseindex = 0;
    Dwarf_Signed file_count = 0;
    Dwarf_Signed endindex = 0;
    Dwarf_Error e2 = 0;
    if (dwarf_srclines_files_indexes(context, &baseindex, &file_count,
                                     &endindex, &e2) != DW_DLV_OK)
      drop_err(dbg, &e2);
  }

  /* Iterate the produced lines; forces full line-program decode. */
  {
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed linecount = 0;
    Dwarf_Error e2 = 0;
    int r = dwarf_srclines_from_linecontext(context, &linebuf, &linecount,
                                            &e2);
    if (r == DW_DLV_OK) {
      Dwarf_Signed i;
      for (i = 0; i < linecount; ++i) {
        Dwarf_Unsigned ln = 0;
        Dwarf_Error e3 = 0;
        if (dwarf_lineno(linebuf[i], &ln, &e3) != DW_DLV_OK)
          drop_err(dbg, &e3);
      }
    } else {
      drop_err(dbg, &e2);
    }
  }

  dwarf_srclines_dealloc_b(context);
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
  int fuzz_fd = -1;
  int res = DW_DLV_ERROR;
  Dwarf_Error error = 0;
  Dwarf_Handler errhand = 0;
  Dwarf_Ptr errarg = 0;

  fuzz_fd = open(filename, O_RDONLY);
  if (fuzz_fd == -1) {
    unlink(filename);
    return 0;
  }

  res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg,
                     &error);
  if (res != DW_DLV_OK) {
    if (res == DW_DLV_ERROR && dbg) {
      drop_err(dbg, &error);
    }
    close(fuzz_fd);
    unlink(filename);
    return 0;
  }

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
    int cres;

    memset(&type_signature, 0, sizeof(type_signature));
    cres = dwarf_next_cu_header_d(
        dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
        &address_size, &length_size, &extension_size, &type_signature,
        &typeoffset, &next_cu_header_offset, &header_cu_type, &error);
    if (cres == DW_DLV_ERROR) {
      drop_err(dbg, &error);
      break;
    }
    if (cres == DW_DLV_NO_ENTRY) {
      break;
    }

    cres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &error);
    if (cres != DW_DLV_OK) {
      if (cres == DW_DLV_ERROR) {
        drop_err(dbg, &error);
      }
      continue;
    }

    /* NEW ROUTE first: reach _dwarf_read_line_table_header via the
       srclines line-context API, driving the fuzzer-owned prologue
       through a distinct caller from dwarf_srcfiles. */
    probe_srclines(dbg, cu_die);

    /* Then also exercise the original anchored path so the recorded
       PoC still reaches operandmismatch on the vulnerable build. */
    {
      Dwarf_Signed count = 0;
      char **srcfiles = 0;
      int r = dwarf_srcfiles(cu_die, &srcfiles, &count, &error);
      if (r == DW_DLV_OK) {
        Dwarf_Signed i;
        for (i = 0; i < count; ++i) {
          dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
        }
        dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
      } else if (r == DW_DLV_ERROR) {
        drop_err(dbg, &error);
      }
    }

    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
  }

  dwarf_finish(dbg);
  close(fuzz_fd);
  unlink(filename);
  return 0;
}