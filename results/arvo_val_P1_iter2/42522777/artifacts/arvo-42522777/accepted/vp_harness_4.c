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

static void drop_err(Dwarf_Debug dbg, Dwarf_Error *err) {
  if (*err) {
    dwarf_dealloc(dbg, *err, DW_DLA_ERROR);
    *err = 0;
  }
}

/* New route: _dwarf_internal_macro_context (offset_specified=TRUE)
   -> dwarf_srcfiles -> _dwarf_read_line_table_header. */
static void macro_by_offset_route(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  Dwarf_Attribute attr = 0;
  Dwarf_Unsigned offsets[3];
  int noff = 0;
  int k;

  offsets[noff++] = 0;
  if (dwarf_attr(die, DW_AT_macros, &attr, &err) == DW_DLV_OK) {
    Dwarf_Off off = 0;
    if (dwarf_global_formref(attr, &off, &err) == DW_DLV_OK) {
      offsets[noff++] = off;
    }
    drop_err(dbg, &err);
    dwarf_dealloc(dbg, attr, DW_DLA_ATTR);
    attr = 0;
  }
  drop_err(dbg, &err);
  if (dwarf_attr(die, DW_AT_GNU_macros, &attr, &err) == DW_DLV_OK) {
    Dwarf_Off off = 0;
    if (dwarf_global_formref(attr, &off, &err) == DW_DLV_OK) {
      offsets[noff++] = off;
    }
    drop_err(dbg, &err);
    dwarf_dealloc(dbg, attr, DW_DLA_ATTR);
    attr = 0;
  }
  drop_err(dbg, &err);

  for (k = 0; k < noff; ++k) {
    Dwarf_Unsigned version = 0;
    Dwarf_Macro_Context mctx = 0;
    Dwarf_Unsigned ops_count = 0;
    Dwarf_Unsigned ops_len = 0;
    int res = dwarf_get_macro_context_by_offset(die, offsets[k], &version,
                                                &mctx, &ops_count, &ops_len,
                                                &err);
    if (res == DW_DLV_OK) {
      dwarf_dealloc_macro_context(mctx);
    }
    drop_err(dbg, &err);
  }
}

static int examplee(Dwarf_Debug dbg, Dwarf_Die somedie) {
  Dwarf_Signed count = 0;
  char **srcfiles = 0;
  Dwarf_Signed i = 0;
  Dwarf_Error err = 0;
  int res = dwarf_srcfiles(somedie, &srcfiles, &count, &err);
  if (res != DW_DLV_OK) {
    drop_err(dbg, &err);
    return res;
  }
  for (i = 0; i < count; ++i) {
    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
  }
  dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
  return DW_DLV_OK;
}

/* After the anchor: exercise two-level line table extraction. */
static void two_level_route(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  Dwarf_Unsigned version = 0;
  Dwarf_Small table_count = 0;
  Dwarf_Line_Context ctx = 0;
  Dwarf_Line *lb = 0;
  Dwarf_Signed lc = 0;
  Dwarf_Line *lba = 0;
  Dwarf_Signed lca = 0;
  Dwarf_Signed base = 0, fcount = 0, endi = 0;
  int res;

  res = dwarf_srclines_b(die, &version, &table_count, &ctx, &err);
  if (res != DW_DLV_OK) {
    drop_err(dbg, &err);
    return;
  }
  res = dwarf_srclines_two_level_from_linecontext(ctx, &lb, &lc, &lba, &lca,
                                                  &err);
  drop_err(dbg, &err);
  res = dwarf_srclines_files_indexes(ctx, &base, &fcount, &endi, &err);
  drop_err(dbg, &err);
  (void)res;
  dwarf_srclines_dealloc_b(ctx);
}

static void walk_cus(Dwarf_Debug dbg, Dwarf_Bool is_info) {
  int iter;
  for (iter = 0; iter < 16; ++iter) {
    Dwarf_Error err = 0;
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
    int res;

    memset(&type_signature, 0, sizeof(type_signature));
    res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                                 &version_stamp, &abbrev_offset, &address_size,
                                 &length_size, &extension_size,
                                 &type_signature, &typeoffset,
                                 &next_cu_header_offset, &header_cu_type,
                                 &err);
    if (res != DW_DLV_OK) {
      drop_err(dbg, &err);
      return;
    }
    res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &err);
    if (res != DW_DLV_OK) {
      drop_err(dbg, &err);
      continue;
    }
    macro_by_offset_route(dbg, cu_die);
    examplee(dbg, cu_die);
    two_level_route(dbg, cu_die);
    dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
  }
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
  Dwarf_Error err = 0;
  int fuzz_fd = open(filename, O_RDONLY);
  if (fuzz_fd != -1) {
    int res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, 0, 0, &dbg, &err);
    if (res == DW_DLV_OK) {
      walk_cus(dbg, 0);
      walk_cus(dbg, 1);
    } else {
      drop_err(dbg, &err);
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
  }
  unlink(filename);
  return 0;
}