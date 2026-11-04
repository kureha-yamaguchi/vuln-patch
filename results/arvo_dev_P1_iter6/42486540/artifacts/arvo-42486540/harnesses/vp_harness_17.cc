#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: reach hfs_find_highest_inum via tsk_fs_open_img -> tsk_fs_open_img_decrypt
//     -> hfs_open (anchor path of the PoC), keeping the reference harness's
//     byte-to-API mapping EXACTLY (data,size) -> mem_open -> tsk_fs_open_img
//     with autodetect (TSK_FS_TYPE_DETECT).
//
// Exploration (new route / new project functions, driven AFTER the anchor):
//  - open the same bytes a SECOND time explicitly as TSK_FS_TYPE_HFS_DETECT
//    (the ISHFS branch of tsk_fs_open_img_decrypt, a call path the reference
//    harness does not take), then drive the resulting fs through
//    hfs_find_highest_inum's downstream siblings via the public dir API
//    (tsk_fs_dir_open_meta / getsize / get) and tsk_fs_file_open_meta.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: exactly the reference harness's byte-to-API mapping ----
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // This is the PoC's own path: autodetect -> hfs_open -> hfs_find_highest_inum
  // -> hfs_cat_traverse.  Reaching here reproduces the recorded crash on the
  // vulnerable build.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Drive hfs_find_highest_inum's downstream (dir walk uses the same catalog
    // B-tree traversal via hfs_dir_open_meta / hfs_cat_get_record_offset).
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n && i < 64; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
    fs->close(fs);
  }
  img->close(img);

  // ---- EXPLORE: re-drive the SAME bytes through the explicit HFS opener ----
  // This takes the TSK_FS_TYPE_ISHFS() branch of tsk_fs_open_img_decrypt
  // (hfs_open with test=0), a distinct call path from the autodetect sweep.
  TSK_IMG_INFO *img2 = mem_open(data, size);
  if (img2 == nullptr)
    return 0;

  TSK_FS_INFO *fs2 = tsk_fs_open_img(img2, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs2 != nullptr) {
    // hfs_find_highest_inum has already run inside hfs_open; now exercise
    // metadata/dir entry points that re-enter the same B-tree traversal with
    // search callbacks (hfs_cat_get_record_offset) using inums derived from
    // the fuzzed data, giving later harnesses a different in-node record route.
    TSK_INUM_T base = fs2->first_inum;
    for (int k = 0; k < 4; ++k) {
      TSK_INUM_T inum = base + (TSK_INUM_T)k;
      if (inum > fs2->last_inum)
        break;
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs2, nullptr, inum);
      if (mf != nullptr)
        tsk_fs_file_close(mf);

      TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs2, inum);
      if (d2 != nullptr) {
        size_t n2 = tsk_fs_dir_getsize(d2);
        for (size_t i = 0; i < n2 && i < 16; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(d2, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(d2);
      }
    }
    fs2->close(fs2);
  }
  img2->close(img2);

  return 0;
}