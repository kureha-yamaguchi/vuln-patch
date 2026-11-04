#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the recorded PoC bytes into tsk_fs_open_img exactly as the
// reference harness does, so the PoC still reaches
//   tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// The NEW route this harness opens is the explicitly-typed HFS opener path:
// after the generic auto-detect open, we re-run the same bytes through
// tsk_fs_open_img with TSK_FS_TYPE_HFS_DETECT forced, so hfs_open is entered
// directly (not only as one of several auto-detect candidates). This exercises
// the same catalog-traversal assumption via a distinct dispatch arm in
// tsk_fs_open_img_decrypt's TSK_FS_TYPE_ISHFS branch, and drives
// hfs_find_highest_inum with fuzzer-controlled catalog_header / node bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor: feed PoC bytes to the API exactly like the reference harness ---
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
      if (fs != nullptr) {
        // Drive the parsed state deeper, like the reference harness.
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
        fs->close(fs);
      }
      img->close(img);
    }
  }

  // --- Explore: force the HFS opener directly (new dispatch arm). ---
  // This enters hfs_open via the TSK_FS_TYPE_ISHFS branch of
  // tsk_fs_open_img_decrypt rather than the auto-detect loop, driving the same
  // untrusted catalog_header / node fields through hfs_find_highest_inum ->
  // hfs_cat_traverse along a route the auto-detect path does not take.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
      if (fs != nullptr) {
        // Also exercise directory traversal into the catalog leaves
        // (hfs_dir_open_meta via tsk_fs_dir_open_meta), which re-walks the
        // same catalog nodes with the same unchecked record offsets.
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
    }
  }

  return 0;
}