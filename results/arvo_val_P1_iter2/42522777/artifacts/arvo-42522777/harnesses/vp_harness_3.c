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
 * Route into dwarf_srcfiles -> _dwarf_read_line_table_header -> operandmismatch
 * through the macro-context entry point (dwarf_get_macro_context ->
 * _dwarf_internal_macro_context -> dwarf_srcfiles). It also probes the
 * DW_AT_stmt_list attribute with dwarf_attr/dwarf_whatform/
 * dwarf_global_formref. The direct dwarf_srcfiles anchor runs afterwards.
 * Bytes-to-API mapping matches the reference harness: the whole input is
 * written to a temp file and opened with dwarf_init_b.
 */

static void probe_stmt_list(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
  Dwarf_Attribute attr = 0;
  Dwarf_Half form = 0;
  Dwarf_Off off = 0;
  int res;

  res = dwarf_attr(die, DW_AT_stmt_list, &attr, errp);
  if (res != DW_DLV_OK) {
    return;
  }
  res = dwarf_whatform(attr, &form, errp);
  if (res == DW_DLV_OK) {
    if (form == DW_FORM_addr) {
      Dwarf_Addr a = 0;
      dwarf_formaddr(attr, &a, errp);
    } else if (form == DW_FORM_data4 || form == DW_FORM_data8 ||
               form == DW_FORM_sec_offset || form == DW_FORM_GNU_ref_alt) {
      dwarf_global_formref(attr, &off, errp);
    }
  }
  dwarf_dealloc(dbg, attr, DW_DLA_ATTR);
}

static void probe_macro(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
  Dwarf_Unsigned version = 0;
  Dwarf_Macro_Context mctx = 0;
  Dwarf_Unsigned unit_off = 0;
  Dwarf_Unsigned ops_count = 0;
  Dwarf_Unsigned ops_len = 0;
  int res;

  (void)dbg;
  /* Internally reads DW_AT_macros / DW_AT_GNU_macros, then calls
     dwarf_srcfiles on the same CU die. */
  res = dwarf_get_macro_context(die, &version, &mctx, &unit_off,
                                &ops_count, &ops_len, errp);
  if (res == DW_DLV_OK && mctx) {
    dwarf_dealloc_macro_context(mctx);
  }
}

static int srcfiles_once(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp,
                         Dwarf_Signed *count_out, char ***files_out)
{
  char **files = 0;
  Dwarf_Signed count = 0;
  int res = dwarf_srcfiles(die, &files, &count, errp);
  (void)dbg;
  if (res != DW_DLV_OK) {
    return res;
  }
  *count_out = count;
  *files_out = files;
  return DW_DLV_OK;
}

static void free_srcfiles(Dwarf_Debug dbg, char **files, Dwarf_Signed count)
{
  Dwarf_Signed i;
  for (i = 0; i < count; ++i) {
    dwarf_dealloc(dbg, files[i], DW_DLA_STRING);
  }
  dwarf_dealloc(dbg, files, DW_DLA_LIST);
}

static void drive_die(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Error *errp)
{
  Dwarf_Signed c1 = 0, c2 = 0;
  char **f1 = 0, **f2 = 0;
  int r1, r2;

  probe_stmt_list(dbg, die, errp);
  probe_macro(dbg, die, errp);

  r1 = srcfiles_once(dbg, die, errp, &c1, &f1);
  r2 = srcfiles_once(dbg, die, errp, &c2, &f2);
  if (r1 == DW_DLV_OK && r2 == DW_DLV_OK) {
    if (c1 != c2) {
      fprintf(stderr, "[oracle:srcfiles-determinism] count %lld vs %lld\n",
              (long long)c1, (long long)c2);
      abort();
    }
    {
      Dwarf_Signed i;
      for (i = 0; i < c1; ++i) {
        if (!f1[i] || !f2[i] || strcmp(f1[i], f2[i]) != 0) {
          fprintf(stderr, "[oracle:srcfiles-determinism] entry %lld differs\n",
                  (long long)i);
          abort();
        }
      }
    }
  }
  if (r1 == DW_DLV_OK) {
    free_srcfiles(dbg, f1, c1);
  }
  if (r2 == DW_DLV_OK) {
    free_srcfiles(dbg, f2, c2);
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
      int cu_iter = 0;
      for (cu_iter = 0; cu_iter < 16; ++cu_iter) {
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
        if (res != DW_DLV_OK) {
          break;
        }
        res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (res == DW_DLV_OK) {
          drive_die(dbg, cu_die, errp);
          dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else {
          break;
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