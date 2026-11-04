#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the same fuzzed image bytes through the APFS pool opener
// (tsk_pool_open_img), a name-sibling of the HFS catalog path that trusts
// on-disk container structure sizes/counts without bounds checks, and then
// keep the PoC's byte-to-API mapping intact by also driving the same bytes
// through tsk_fs_open_img(..., TSK_FS_TYPE_DETECT) exactly like the reference
// harness, so auto-detect still routes into hfs_open/hfs_cat_traverse.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Build an in-memory image from the raw fuzz bytes, identically to the
  // reference harness (no length prefix, no re-encoding).
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // --- NEW ROUTE (H7): APFS pool container opener ---------------------------
  // tsk_pool_open_img builds a vector over imgs/offsets and constructs an
  // APFSPoolCompat from the untrusted container bytes. We let the fuzzer own
  // the NX superblock / object-map fields by passing the same raw image.
  // Carve a candidate pool byte offset from the first bytes so the fuzzer can
  // push the parse to different positions inside the image. Give it the whole
  // range (do not clamp to a "safe" value).
  {
    TSK_OFF_T pool_off = 0;
    if (size >= 8) {
      uint64_t raw = 0;
      memcpy(&raw, data, 8);
      // Keep it inside the image so the opener actually reads container bytes
      // rather than immediately failing the I/O bounds check; modulo over the
      // image size still lets the fuzzer reach every byte boundary.
      pool_off = (TSK_OFF_T)(raw % (uint64_t)size);
    }

    TSK_IMG_INFO *const imgs[1] = { img };
    const TSK_OFF_T offsets[1] = { pool_off };

    // TSK_POOL_TYPE_DETECT: construct APFSPoolCompat from untrusted bytes.
    const TSK_POOL_INFO *pool =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);
    if (pool != nullptr) {
      // The library owns the pool object; close it through its own method
      // if available. Pool teardown is driven via close().
      if (pool->close != nullptr) {
        pool->close(pool);
      }
    } else {
      tsk_error_reset();
    }

    // Also exercise the explicit APFS pool type path, which uses a slightly
    // different error-handling branch in tsk_pool_open_img.
    const TSK_POOL_INFO *pool2 =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_APFS);
    if (pool2 != nullptr) {
      if (pool2->close != nullptr) {
        pool2->close(pool2);
      }
    } else {
      tsk_error_reset();
    }
  }

  // --- ANCHOR: keep the reference harness's byte-to-API mapping exactly -----
  // Auto-detect dispatch -> hfs_open -> hfs_find_highest_inum ->
  // hfs_cat_traverse, the PoC's own route. This keeps the recorded PoC a valid
  // seed and lets the fuzzer mutate it to reach siblings.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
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