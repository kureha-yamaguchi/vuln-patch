#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: reach hfs_find_highest_inum via the exact anchor path of the PoC:
//   tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT)
//     -> tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum
//        -> hfs_cat_traverse  (the crash site)
//
// The reference harness maps bytes to the API via mem_open(data,size) then
// tsk_fs_open_img(img, 0, FSTYPE).  We keep that mapping EXACTLY so the PoC
// still triggers, and add a NEW ROUTE by also driving the same opened fs
// through the metadata/highest-inum region using public APIs the accepted
// set does not call (tsk_fs_file_open_meta on the volume's own inum range,
// tsk_fs_dir_open_meta on root), exercising the same unvalidated-header
// catalog walk from additional call paths.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) Exact byte-to-API mapping of the reference harness: the whole buffer
  //    is the raw image, offset 0, autodetect.  This is what makes the
  //    recorded PoC a valid seed and reproduces the anchor crash.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: this call drives hfs_open -> hfs_find_highest_inum ->
  // hfs_cat_traverse on the vulnerable build and crashes there.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // 2) NEW ROUTE / exploration (runs only on the fixed build, where the
    //    anchor crash is gone): re-enter the catalog B-tree walk through
    //    different public entry points than the accepted set used, driving
    //    the same trusted-header catalog state.

    // Walk a range of inums around the volume-declared root and the
    // highest-inum fallback region.  tsk_fs_file_open_meta goes through
    // hfs_inode_lookup -> hfs_cat_get_record_offset -> hfs_cat_traverse,
    // a sibling traversal entry (H1) over the same unvalidated node buffer.
    TSK_INUM_T base = fs->root_inum;
    for (TSK_INUM_T off = 0; off < 8; ++off) {
      TSK_INUM_T inum = base + off;
      if (inum < fs->first_inum || inum > fs->last_inum)
        continue;
      TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (file != nullptr)
        tsk_fs_file_close(file);
    }

    // Also exercise the directory-enumeration path (H2):
    // tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      if (n > 64) n = 64;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *df = tsk_fs_dir_get(dir, i);
        if (df != nullptr)
          tsk_fs_file_close(df);
      }
      tsk_fs_dir_close(dir);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}