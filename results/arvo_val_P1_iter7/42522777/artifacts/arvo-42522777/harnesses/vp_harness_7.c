/* H5 harness: drive operandmismatch via dwarf_srcfiles over many CUs/dies.
   Keeps the reference harness's byte-to-API mapping for the anchor PoC,
   then explores additional routes (CU iteration, child DIEs, and the
   not-yet-exercised dwarf_errmsg_by_number) around that anchor. */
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

static int do_srcfiles(Dwarf_Debug dbg, Dwarf_Die somedie, Dwarf_Error *error) {
  Dwarf_Signed count = 0;
  char **srcfiles = 0;
  Dwarf_Signed i = 0;
  int res = 0;

  res = dwarf_srcfiles(somedie, &srcfiles, &count, error);
  if (res != DW_DLV_OK) {
    if (res == DW_DLV_ERROR && error && *error) {
      /* Exercise a not-yet-covered helper on the real error number. */
      Dwarf_Unsigned en = dwarf_errno(*error);
      (void)dwarf_errmsg_by_number(en);
      dwarf_dealloc_error(dbg, *error);
      *error = 0;
    }
    return res;
  }
  for (i = 0; i < count; ++i) {
    dwarf_dealloc(dbg, srcfiles[i], DW_DLA_STRING);
  }
  dwarf_dealloc(dbg, srcfiles, DW_DLA_LIST);
  return DW_DLV_OK;
}

/*  Recurse over children and siblings of a DIE, calling dwarf_srcfiles on
    each.  This drives _dwarf_read_line_table_header / operandmismatch for
    every DIE carrying a DW_AT_stmt_list in the CU, which the reference
    harness does not do (it only hits the first CU's first sibling). */
static void walk_dies(Dwarf_Debug dbg, Dwarf_Die in_die, Dwarf_Bool is_info,
                      int depth, Dwarf_Error *errp) {
  Dwarf_Die cur = in_die;
  int sres = DW_DLV_OK;

  if (depth > 40) {
    return;
  }
  while (sres == DW_DLV_OK && cur) {
    Dwarf_Die child = 0;
    Dwarf_Die sib = 0;

    /* Anchor: this reaches operandmismatch via the line header read. */
    do_srcfiles(dbg, cur, errp);

    /* Descend into children (new route vs. reference harness). */
    {
      int cres = dwarf_child(cur, &child, errp);
      if (cres == DW_DLV_ERROR && errp && *errp) {
        dwarf_dealloc_error(dbg, *errp);
        *errp = 0;
      } else if (cres == DW_DLV_OK && child) {
        walk_dies(dbg, child, is_info, depth + 1, errp);
      }
    }

    /* Move to next sibling. */
    sres = dwarf_siblingof_b(dbg, cur, is_info, &sib, errp);
    if (sres == DW_DLV_ERROR && errp && *errp) {
      dwarf_dealloc_error(dbg, *errp);
      *errp = 0;
    }
    if (cur != in_die) {
      dwarf_dealloc(dbg, cur, DW_DLA_DIE);
    }
    cur = sib;
  }
  if (child_cleanup_unused_marker) {
  }
}

/* silence unused label pattern */
static const int child_cleanup_unused_marker = 0;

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
  Dwarf_Error error = 0;
  Dwarf_Error *errp = &error;

  fuzz_fd = open(filename, O_RDONLY);
  if (fuzz_fd != -1) {
    res = dwarf_init_b(fuzz_fd, DW_GROUPNUMBER_ANY, errhand, errarg, &dbg, errp);
    if (res == DW_DLV_OK) {
      Dwarf_Bool is_info = 1;
      int cu_round = 0;

      /*  Iterate over ALL CUs, not just the first (new route).  Each CU's
          first DIE and its descendants are driven through dwarf_srcfiles,
          so the long-opcode-array / operandmismatch overread (H5) can be
          reached via many different DW_AT_stmt_list offsets and layouts. */
      while (cu_round < 64) {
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
        int nres = 0;
        Dwarf_Die cu_die = 0;

        memset(&type_signature, 0, sizeof(type_signature));

        nres = dwarf_next_cu_header_d(
            dbg, is_info, &cu_header_length, &version_stamp, &abbrev_offset,
            &address_size, &length_size, &extension_size, &type_signature,
            &typeoffset, &next_cu_header_offset, &header_cu_type, errp);
        if (nres == DW_DLV_ERROR) {
          if (errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
          }
          break;
        }
        if (nres == DW_DLV_NO_ENTRY) {
          /*  Reached end of this section; if we started with .debug_info,
              flip to .debug_types and keep exploring (another route). */
          if (is_info) {
            is_info = 0;
            cu_round = 0;
            continue;
          }
          break;
        }

        nres = dwarf_siblingof_b(dbg, NULL, is_info, &cu_die, errp);
        if (nres == DW_DLV_OK && cu_die) {
          /*  Exactly the reference mapping for the anchor call on the first
              CU DIE, then exploration via child/sibling recursion. */
          walk_dies(dbg, cu_die, is_info, 0, errp);
          dwarf_dealloc(dbg, cu_die, DW_DLA_DIE);
        } else if (nres == DW_DLV_ERROR) {
          if (errp && *errp) {
            dwarf_dealloc_error(dbg, *errp);
            *errp = 0;
          }
        }
        ++cu_round;
      }
    } else if (res == DW_DLV_ERROR && errp && *errp) {
      dwarf_dealloc_error(dbg, *errp);
      *errp = 0;
    }
  }

  dwarf_finish(dbg);
  if (fuzz_fd != -1) {
    close(fuzz_fd);
  }
  unlink(filename);
  return 0;
}