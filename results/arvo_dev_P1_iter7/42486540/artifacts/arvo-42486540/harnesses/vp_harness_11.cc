#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the PoC bytes through tsk_fs_open_img exactly as the reference
// harness does so the recorded PoC still reaches hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse.  Then EXPLORE a new route into
// the same region: open the HFS+ filesystem a SECOND time with an explicit
// HFS type (TSK_FS_TYPE_HFS_DETECT) so the dispatch path skips auto-detect and
// forwards straight to hfs_open via the TSK_FS_TYPE_ISHFS branch of
// tsk_fs_open_img_decrypt, and additionally probe the metadata/directory
// traversal path (tsk_fs_dir_open_meta / tsk_fs_file_open_meta) which is
// another caller of hfs_cat_traverse that the inum-scan path does not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: feed (data, size) to the API exactly as the reference does ----
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
      if (fs != nullptr) {
        // Drive the catalog traversal through directory/metadata lookup too,
        // reaching hfs_dir_open_meta / hfs_cat_get_record_offset which call
        // hfs_cat_traverse along a different path than hfs_find_highest_inum.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
          size_t n = tsk_fs_dir_getsize(dir);
          if (n > 64) n = 64;
          for (size_t i = 0; i < n; ++i) {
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

  // ---- EXPLORE: NEW ROUTE — explicit HFS type bypasses auto-detect ----
  // This forwards through tsk_fs_open_img_decrypt's TSK_FS_TYPE_ISHFS branch
  // directly to hfs_open(.., test=0) instead of the auto-detect loop
  // (test=1), exercising hfs_find_highest_inum / hfs_cat_traverse with the
  // same attacker-controlled catalog_header and node record bytes but a
  // different call configuration the first invocation does not take.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
      if (fs != nullptr) {
        // Probe a metadata open which also walks the catalog B-tree.
        TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
        if (file != nullptr)
          tsk_fs_file_close(file);
        fs->close(fs);
      }
      img->close(img);
    }
  }

  return 0;
}