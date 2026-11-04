#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H5: drive the SAME parsed HFS+ catalog state into hfs_cat_traverse via a
// DIFFERENT consumer path than the accepted harnesses took for the anchor.
//
// Anchor: tsk_fs_open_img(..., TSK_FS_TYPE_HFS_DETECT) reproduces the known
//   route hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse, where the
//   per-record callback (hfs_find_highest_inum_cb) dereferences a key pointer
//   whose record offset is within range but whose key length can span past the
//   nodesize buffer.
//
// New route: after the image opens, we walk the catalog B-tree through the
//   directory-enumeration path (tsk_fs_dir_open_meta -> hfs_dir_open_meta ->
//   hfs_cat_traverse with hfs_dir_open_meta's own callback). That callback is a
//   distinct consumer of the same trusted record-offset / key-length array, so
//   a malformed node that keeps rec_off in-range but lets the key run past the
//   buffer end triggers the identical out-of-bounds assumption on a code path
//   the fix may not have hardened. We drive multiple attacker-chosen inums so
//   the fuzzer can select which catalog subtree gets walked.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to form a plausible HFS+ container plus control fields.
  if (size < 64)
    return 0;

  // --- Carve the controlling fields from the fuzz bytes. ---
  // These bytes let libFuzzer explicitly own:
  //   - which directory inum we walk (selecting the catalog subtree / node),
  //   - a secondary inum, to exercise re-entrant traversal.
  // We do NOT clamp them to "safe" values; the whole point is to let the
  // callback see record offsets / key lengths that violate the nodesize bound.
  TSK_INUM_T carved_inum1 =
      (TSK_INUM_T)(((uint32_t)data[0]) |
                   ((uint32_t)data[1] << 8) |
                   ((uint32_t)data[2] << 16) |
                   ((uint32_t)data[3] << 24));
  TSK_INUM_T carved_inum2 =
      (TSK_INUM_T)(((uint32_t)data[4]) |
                   ((uint32_t)data[5] << 8) |
                   ((uint32_t)data[6] << 16) |
                   ((uint32_t)data[7] << 24));

  // Keep the reference harness's exact bytes-to-API mapping: the whole buffer
  // is handed to the in-memory image unchanged (no length prefix, no
  // re-encoding), so the recorded PoC remains a valid seed.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: autodetect dispatch funnels into hfs_open, which calls
  // hfs_find_highest_inum -> hfs_cat_traverse on the catalog header taken from
  // the (attacker-controlled) superblock. This reproduces the known route.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // NEW ROUTE: walk the catalog B-tree through the directory-enumeration
    // consumer (hfs_dir_open_meta) rather than the fls recursion. This reaches
    // hfs_cat_traverse with a different callback that dereferences the record
    // key — the H5 sibling site.
    //
    // Drive several attacker-chosen inums so the fuzzer can steer which node /
    // subtree traversal consults, exercising the per-record key dereference on
    // nodes whose offset array / key lengths it mutates.
    const TSK_INUM_T targets[] = {
        fs->root_inum,
        carved_inum1,
        carved_inum2,
    };

    for (unsigned t = 0; t < sizeof(targets) / sizeof(targets[0]); ++t) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, targets[t]);
      if (dir != nullptr) {
        // Enumerate entries: each get touches names parsed from catalog
        // records traversed via hfs_cat_traverse's callback path.
        size_t n = tsk_fs_dir_getsize(dir);
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr) {
            // Touch the per-file metadata/attrs to force the library to
            // resolve catalog records for this entry too.
            int na = tsk_fs_file_attr_getsize(f);
            for (int a = 0; a < na; ++a) {
              (void)tsk_fs_file_attr_get_idx(f, a);
            }
            tsk_fs_file_close(f);
          }
        }
        tsk_fs_dir_close(dir);
      }
      // Clear any error state between re-entrant traversals so a failed
      // lookup on one inum doesn't suppress exploration of the next.
      tsk_error_reset();
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}