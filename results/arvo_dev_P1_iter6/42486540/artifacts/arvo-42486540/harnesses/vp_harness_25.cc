#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the PoC bytes through the exact anchor path
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//   hfs_find_highest_inum -> hfs_cat_traverse
// with TSK_FS_TYPE_DETECT, exactly as the reference harness does for
// the same bytes-to-API mapping (mem_open(data,size), offset 0).
//
// New route beyond the reference harness: after the open succeeds on the
// fixed build, we exercise hfs_dir_open_meta via tsk_fs_dir_open_meta on
// a fuzzer-chosen inum (carved from the input), reaching hfs_cat_traverse
// through the directory-walk entry path rather than only the root_inum
// fls walk the reference harness performs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Same byte-to-API mapping as the reference harness: whole buffer is the
  // image, offset 0, autodetect filesystem type.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor path: this is the call whose stack the PoC crashes at inside
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // New route not taken by the reference harness: directly drive the
    // metadata-directory open path (hfs_dir_open_meta via
    // tsk_fs_dir_open_meta) for a fuzzer-chosen inum. This re-enters the
    // same catalog B-tree walk (hfs_cat_traverse) through a different
    // caller than hfs_find_highest_inum.
    TSK_INUM_T target = fs->root_inum;
    if (size >= 8) {
      // Carve an inum from the tail bytes, giving the fuzzer the whole
      // range rather than clamping to a safe value.
      TSK_INUM_T carved = 0;
      for (int i = 0; i < 8; ++i)
        carved = (carved << 8) | data[size - 1 - i];
      // Keep it within the declared inum bounds so we hit the traversal
      // path rather than being rejected early for an out-of-range addr.
      if (fs->last_inum >= fs->first_inum) {
        TSK_INUM_T span = fs->last_inum - fs->first_inum + 1;
        if (span != 0)
          target = fs->first_inum + (carved % span);
      }
    }

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, target);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also exercise the reference walk so the PoC's own route still runs.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}