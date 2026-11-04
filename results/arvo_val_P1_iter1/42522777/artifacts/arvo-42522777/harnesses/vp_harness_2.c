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

static void clear_err(Dwarf_Debug dbg, Dwarf_Error *err) {
  if (*err) {
    dwarf_dealloc(dbg, *err, DW_DLA_ERROR);
    *err = 0;
  }
}

/* Drive the line-table header reader through _dwarf_internal_srclines
   (dwarf_srclines_b) and query the resulting line context.
   Returns file_count (or -1 if unavailable). */
static Dwarf_Signed explore_srclines(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  Dwarf_Unsigned version = 0;
  Dwarf_Small table_count = 0;
  Dwarf_Line_Context ctx = 0;
  Dwarf_Signed file_count = -1;
  int res;

  res = dwarf_srclines_b(die, &version, &table_count, &ctx, &err);
  if (res != DW_DLV_OK) {
    clear_err(dbg, &err);
    return -1;
  }
  {
    Dwarf_Signed base = 0, cnt = 0, end = 0;
    res = dwarf_srclines_files_indexes(ctx, &base, &cnt, &end, &err);
    if (res == DW_DLV_OK) {
      file_count = cnt;
    }
    clear_err(dbg, &err);
  }
  {
    const char *cd = 0;
    if (dwarf_srclines_comp_dir(ctx, &cd, &err) == DW_DLV_OK && cd) {
      volatile size_t l = strlen(cd);
      (void)l;
    }
    clear_err(dbg, &err);
  }
  {
    Dwarf_Unsigned v2 = 0;
    Dwarf_Small tc2 = 0;
    dwarf_srclines_version(ctx, &v2, &tc2, &err);
    clear_err(dbg, &err);
  }
  {
    Dwarf_Line *linebuf = 0;
    Dwarf_Signed count = 0;
    res = dwarf_srclines_from_linecontext(ctx, &linebuf, &count, &err);
    if (res == DW_DLV_OK) {
      Dwarf_Signed i;
      for (i = 0; i < count && i < 64; ++i) {
        Dwarf_Unsigned lineno = 0;
        Dwarf_Addr addr = 0;
        char *src = 0;
        dwarf_lineno(linebuf[i], &lineno, &err);
        clear_err(dbg, &err);
        dwarf_lineaddr(linebuf[i], &addr, &err);
        clear_err(dbg, &err);
        if (dwarf_linesrc(linebuf[i], &src, &err) == DW_DLV_OK && src) {
          dwarf_dealloc(dbg, src, DW_DLA_STRING);
        }
        clear_err(dbg, &err);
      }
    }
    clear_err(dbg, &err);
  }
  {
    Dwarf_Line *lb = 0, *act = 0;
    Dwarf_Signed c1 = 0, c2 = 0;
    dwarf_srclines_two_level_from_linecontext(ctx, &lb, &c1, &act, &c2, &err);
    clear_err(dbg, &err);
  }
  dwarf_srclines_dealloc_b(ctx);
  return file_count;
}

static void explore_macro(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  Dwarf_Unsigned version = 0;
  Dwarf_Macro_Context mctx = 0;
  Dwarf_Unsigned off = 0, cnt = 0, len = 0;
  int res = dwarf_get_macro_context(die, &version, &mctx, &off, &cnt, &len,
                                    &err);
  if (res == DW_DLV_OK) {
    dwarf_dealloc_macro_context(mctx);
  }
  clear_err(dbg, &err);
}

static Dwarf_Signed do_srcfiles(Dwarf_Debug dbg, Dwarf_Die die, int *ok) {
  Dwarf_Error err = 0;
  char **srcfiles = 0;
  Dwarf_Signed count = 0, i;
  int res = dwarf_srcfiles(die, &srcfiles, &count, &err);
  *ok = 0;
  if (res != DW_DLV_OK) {
    clear_err(dbg, &err);
    return 0;
  }
  *ok = 1;
  for (i = 0; i < count; ++i) {
    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
  }
  dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
  return count;
}

static void probe_die(Dwarf_Debug dbg, Dwarf_Die die) {
  Dwarf_Error err = 0;
  int errcount = 0;
  Dwarf_Signed fc;
  int sok = 0;
  Dwarf_Signed scount;

  /* Explore first: header-only checker path (_dwarf_internal_printlines). */
  dwarf_check_lineheader_b(die, &errcount, &err);
  clear_err(dbg, &err);
  /* _dwarf_internal_srclines path. */
  fc = explore_srclines(dbg, die);
  /* _dwarf_internal_macro_context -> dwarf_srcfiles path. */
  explore_macro(dbg, die);
  /* Anchor. */
  scount = do_srcfiles(dbg, die, &sok);
  /* Second call: re-entrant use on the same die/context. */
  {
    int sok2 = 0;
    Dwarf_Signed scount2 = do_srcfiles(dbg, die, &sok2);
    if (sok && sok2 && scount != scount2) {
      fprintf(stderr,
              "[oracle:srcfiles-nondeterministic] %lld vs %lld\n",
              (long long)scount, (long long)scount2);
      abort();
    }
  }
  /* Header file list from srcfiles cannot exceed what the full line
     program (header + define_file) reports. */
  if (sok && fc >= 0 && scount > fc) {
    fprintf(stderr,
            "[oracle:srcfiles-gt-linecontext] srcfiles=%lld files=%lld\n",
            (long long)scount, (long long)fc);
    abort();
  }
}

static void walk_cus(Dwarf_Debug dbg, Dwarf_Bool is_info, int maxcu) {
  int n;
  for (n = 0; n < maxcu; ++n) {
    Dwarf_Error err = 0;
    Dwarf_Unsigned cu_header_length = 0, typeoffset = 0, next = 0;
    Dwarf_Half version_stamp = 0, address_size = 0, length_size = 0,
               extension_size = 0, header_cu_type = 0;
    Dwarf_Off abbrev_offset = 0;
    Dwarf_Sig8 sig;
    Dwarf_Die cu_die = 0;
    int res;
    memset(&sig, 0, sizeof(sig));
    res = dwarf_next_cu_header_d(dbg, is_info, &cu_header_length,
                                 &version_stamp, &abbrev_offset, &address_size,
                                 &length_size, &extension_size, &sig,
                                 &typeoffset, &next, &header_cu_type, &err);
    if (res != DW_DLV_OK) {
      clear_err(dbg, &err);
      return;
    }
    res = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, &err);
    if (res == DW_DLV_OK) {
      probe_die(dbg, cu_die);
      dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
    } else {
      clear_err(dbg, &err);
    }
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
  Dwarf_Error error = 0;
  Dwarf_Handler errhand = 0;
  Dwarf_Ptr errarg = 0;

  fuzz_fd = open(filename, O_RDONLY);
  if (fuzz_fd != -1) {
    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg,
                       &error);
    if (res == DW_DLV_OK) {
      /* Same first CU (is_info == 0) as the reference, then continue
         over remaining CUs in that section, then the other section. */
      walk_cus(dbg, 0, 16);
      walk_cus(dbg, 1, 16);
    } else {
      if (error) {
        dwarf_dealloc(dbg, error, DW_DLA_ERROR);
        error = 0;
      }
    }
    dwarf_finish(dbg);
    close(fuzz_fd);
  }
  unlink(filename);
  return 0;
}