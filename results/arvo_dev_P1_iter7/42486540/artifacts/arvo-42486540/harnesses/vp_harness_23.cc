#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: open the same image bytes through tsk_pool_open_img (the APFS pool
// container opener) BEFORE driving the recorded PoC through the anchored HFS
// catalog-traversal path via tsk_fs_open_img. This exercises a project entry
// point no accepted harness reaches (tsk_pool_open_img), opening a new route
// into the "trust on-disk structure sizes/counts" region, then preserves the
// reference harness's exact byte->API mapping so the recorded PoC still drives
// hfs_cat_traverse unchanged.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // --- NEW ROUTE (H7): pool container opener over the same image bytes ---
  // tsk_pool_open_img builds a vector over imgs/offsets and constructs an
  // APFSPoolCompat from untrusted container bytes in TSK_POOL_TYPE_DETECT mode.
  // Give the fuzzer the whole offset range for the pool container so it can
  // drive the APFS NX superblock / object-map parsing without clamping.
  {
    TSK_OFF_T pool_off = 0;
    if (size >= 8) {
      uint64_t raw = 0;
      memcpy(&raw, data, 8);
      // Keep the offset inside the image so the opener actually reads header
      // bytes derived from the fuzz input rather than failing on a wild seek.
      TSK_OFF_T img_size = img->size;
      if (img_size > 0) {
        pool_off = (TSK_OFF_T)(raw % (uint64_t)img_size);
      }
    }

    TSK_IMG_INFO *const imgs[1] = { img };
    const TSK_OFF_T offsets[1] = { pool_off };

    const TSK_POOL_INFO *pool =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);
    if (pool != nullptr && pool->close != nullptr) {
      pool->close(pool);
    } else {
      tsk_error_reset();
    }

    // Also try the explicit APFS type path so a different internal branch of
    // the same opener parses the attacker-controlled container fields.
    const TSK_POOL_INFO *pool2 =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_APFS);
    if (pool2 != nullptr && pool2->close != nullptr) {
      pool2->close(pool2);
    } else {
      tsk_error_reset();
    }
  }

  // --- ANCHOR: reference harness byte->API mapping, verbatim ---
  // Pass the raw image bytes at offset 0 with auto-detect, exactly as the
  // reference harness does, so the recorded PoC still reaches hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs->close(fs);
  } else {
    tsk_error_reset();
  }

  img->close(img);
  return 0;
}