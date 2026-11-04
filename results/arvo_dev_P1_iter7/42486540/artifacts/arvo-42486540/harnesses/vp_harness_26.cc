#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: open the same untrusted image bytes through the APFS pool
// container entry point tsk_pool_open_img() BEFORE driving them through
// the HFS catalog traversal path that reproduces the anchored crash.
//
// The anchor preserves the reference harness's exact byte-to-API mapping:
// the raw (data, size) buffer becomes the in-memory image via mem_open()
// and is handed to tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT), which
// dispatches into hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----------------------------------------------------------------
  // NEW ROUTE (H7): drive the same untrusted bytes through the pool
  // container opener.  tsk_pool_open_img builds a vector over the
  // supplied imgs/offsets and constructs an APFSPoolCompat straight
  // from the on-disk container bytes without bounds-validating the
  // structure sizes/counts -- the same trust-the-on-disk-size pattern
  // as the HFS catalog node code.
  // ----------------------------------------------------------------
  {
    TSK_IMG_INFO *pool_img = mem_open(data, size);
    if (pool_img != nullptr) {
      TSK_IMG_INFO *const imgs[1] = { pool_img };
      const TSK_OFF_T offsets[1] = { 0 };

      // Exercise both detect and explicit-APFS dispatch arms.
      const TSK_POOL_INFO *pool =
          tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);
      if (pool != nullptr && pool->close != nullptr) {
        pool->close(pool);
      }

      const TSK_POOL_INFO *pool2 =
          tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_APFS);
      if (pool2 != nullptr && pool2->close != nullptr) {
        pool2->close(pool2);
      }

      // The library does not own pool_img; close it ourselves.
      pool_img->close(pool_img);
    }
  }

  // ----------------------------------------------------------------
  // ANCHOR: reproduce the reference harness's byte-to-API mapping
  // exactly so the recorded PoC still reaches hfs_cat_traverse.
  // ----------------------------------------------------------------
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs->close(fs);
  }

  img->close(img);
  return 0;
}