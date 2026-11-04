#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into the hfs_cat_traverse region:
//
// The reference harness feeds (data, size) straight into tsk_fs_open_img
// with TSK_FS_TYPE_HFS_DETECT (the DETECT path), which walks the opener
// table and ends up in hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// We keep that exact byte-to-API mapping for the PoC (mem_open(data,size),
// then tsk_fs_open_img at offset 0), which anchors the known crash. But we
// EXPLORE around it by driving the same bytes through a DIFFERENT public
// entry point first: tsk_fs_open_img with the explicit HFS type
// (TSK_FS_TYPE_HFS), which goes through tsk_fs_open_img_decrypt's
// TSK_FS_TYPE_ISHFS branch -> hfs_open(..., test=0) instead of the
// autodetect branch -> hfs_open(..., test=1). This reaches hfs_cat_traverse
// along the non-detect ('test'=0) path, which no accepted harness exercises.
//
// Then, if an fs successfully opens, we also drive the parsed state deeper
// via hfs_dir_open_meta (through tsk_fs_dir_open_meta on the root inum),
// which is another caller of hfs_cat_traverse.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- EXPLORE: explicit-HFS route into hfs_open(test=0) -> cat_traverse ---
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs =
          tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS);
      if (fs != nullptr) {
        // Drive the parsed state deeper: another caller of hfs_cat_traverse.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
          size_t n = tsk_fs_dir_getsize(dir);
          for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(dir);
        }

        // Also probe metadata-directory open paths that re-enter the catalog.
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
        if (mf != nullptr)
          tsk_fs_file_close(mf);

        fs->close(fs);
      }
      img->close(img);
    }
  }

  // --- ANCHOR: reproduce the reference harness byte-to-API mapping exactly.
  // Autodetect path -> hfs_open(..., test=1) -> hfs_find_highest_inum ->
  // hfs_cat_traverse, which is where the recorded PoC crashes.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
      return 0;

    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs != nullptr) {
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
      fs->close(fs);
    }
    img->close(img);
  }

  return 0;
}