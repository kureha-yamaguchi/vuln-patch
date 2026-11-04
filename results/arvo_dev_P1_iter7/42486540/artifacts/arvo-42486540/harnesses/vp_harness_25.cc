#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the raw image bytes through tsk_pool_open_img() (a public
// entry point no accepted harness calls) BEFORE anchoring on the known HFS+
// catalog-traversal crash via tsk_fs_open_img().
//
// The PoC byte-to-API mapping is preserved exactly: the whole (data, size)
// buffer is handed to mem_open() and then to tsk_fs_open_img(img, 0,
// TSK_FS_TYPE_DETECT) — identical to the reference harness — so the recorded
// PoC still reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// The new route is tsk_pool_open_img() which constructs an APFSPoolCompat over
// the same untrusted image bytes (different dialect, same "trust on-disk
// structure sizes/counts" pattern). It runs first so that on a fixed build,
// where the HFS crash is gone, the fuzzer can explore the pool path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- New route: APFS pool container over the same image bytes. ----
  // Build a single-image, single-offset array and let the library parse the
  // NX superblock / object-map fields straight out of the fuzz bytes.
  {
    TSK_IMG_INFO *pool_img = mem_open(data, size);
    if (pool_img != nullptr) {
      TSK_IMG_INFO *imgs[1] = { pool_img };
      TSK_OFF_T offsets[1] = { 0 };

      // TSK_POOL_TYPE_DETECT drives APFSPoolCompat construction from the
      // untrusted container bytes; it may throw std::runtime_error internally,
      // which tsk_pool_open_img catches. We must not free what the library
      // owns on success, but the pool does not take ownership of pool_img, so
      // we close the image ourselves afterwards.
      const TSK_POOL_INFO *pool =
          tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);

      if (pool != nullptr && pool->close != nullptr) {
        pool->close(pool);
      }

      pool_img->close(pool_img);
    }
  }

  // ---- Anchor: reproduce the recorded HFS+ catalog-traversal path. ----
  // Exact reference-harness byte-to-API mapping so the seeded PoC still fires.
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