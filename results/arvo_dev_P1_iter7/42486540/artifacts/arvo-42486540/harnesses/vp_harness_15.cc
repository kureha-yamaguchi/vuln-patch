#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: reach hfs_find_highest_inum -> hfs_cat_traverse through the public
// tsk_fs_open_img entry point, exactly as the reference harness maps the
// PoC bytes.  The reference harness passes (data, size) to mem_open and then
// tsk_fs_open_img(img, 0, FSTYPE).  We keep that mapping byte-for-byte so the
// recorded PoC still drives the vulnerable catalog traversal.
//
// We diverge by driving the SAME opened filesystem through additional public
// routes that no accepted harness has taken for this region:
//   - tsk_fs_open_img with explicit TSK_FS_TYPE_HFS_DETECT (forces the HFS
//     opener directly, bypassing the multi-FS auto-detect loop), re-running
//     hfs_find_highest_inum / hfs_cat_traverse on a second, independent open.
//   - after a successful open, exercise tsk_fs_dir_open_meta on fs->root_inum
//     which walks hfs_dir_open_meta -> hfs_cat_traverse along the leaf path.
//
// All work before the known-crash call is real, so on the fixed build the
// whole harness runs and the fuzzer can explore these routes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping for the PoC exactly.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Route 1: force the HFS opener explicitly (not auto-detect). This takes
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse directly, skipping
  // the preceding NTFS/FAT/EXT/... attempts in the auto-detect loop. A
  // different entry path into the touched code.
  TSK_FS_INFO *fs_hfs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs_hfs != nullptr) {
    // Drive the leaf-node traversal path (hfs_dir_open_meta -> hfs_cat_traverse)
    // before tearing down.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs_hfs, fs_hfs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
    fs_hfs->close(fs_hfs);
  }

  // Route 2 / anchor: the reference harness's own auto-detect open, which is
  // what the recorded PoC was shaped for. This is the direct reproduction path
  // into hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs->close(fs);
  }

  img->close(img);
  return 0;
}