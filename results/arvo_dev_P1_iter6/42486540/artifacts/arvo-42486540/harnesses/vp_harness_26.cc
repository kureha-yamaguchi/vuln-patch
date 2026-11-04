#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: reach hfs_find_highest_inum via the anchor path
// (tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum
//  -> hfs_cat_traverse). Keep the reference harness's exact byte-to-API mapping
// for the PoC: pass (data,size) straight through mem_open and call
// tsk_fs_open_img with autodetect at offset 0. Explore around the anchor by
// also opening the filesystem explicitly as HFS (the ISHFS branch of
// tsk_fs_open_img_decrypt, test=0) which drives the same catalog-header-trusting
// walk through a different call path than autodetect (test=1).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor: exactly the reference harness's mapping ---
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
      if (fs != nullptr) {
        // Drive directory enumeration to exercise more of the region, mirroring
        // the reference harness's post-open work.
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
        fs->close(fs);
      }
      img->close(img);
    }
  }

  // --- Explore: same bytes, different route into hfs_open / hfs_find_highest_inum.
  // Open explicitly as HFS (test=0) via the ISHFS branch of
  // tsk_fs_open_img_decrypt, a distinct call path from the autodetect loop.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
      if (fs != nullptr) {
        // Reach hfs_dir_open_meta on the root directory, another caller of
        // hfs_cat_traverse that trusts the same catalog header fields.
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