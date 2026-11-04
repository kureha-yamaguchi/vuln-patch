#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Drive the HFS catalog-traversal region through a different public entry
// point than the reference harness: tsk_fs_open_img_decrypt() with an explicit
// HFS type and a non-empty password, plus a TSK_FS_TYPE_DETECT autodetect pass.
// Both routes feed the PoC bytes to mem_open() exactly as the reference harness
// does, so the recorded PoC still reaches hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same byte-to-API mapping as the reference harness: the whole buffer is the
  // raw disk image. No prefix consumed, no re-encoding.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Route 1: explicit HFS open via the decrypt entry point with a non-empty
  // password string. This exercises tsk_fs_open_img_decrypt() directly (not the
  // "" wrapper tsk_fs_open_img() uses) and routes into hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse.
  {
    TSK_FS_INFO *fs =
        tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_HFS_DETECT, "fuzzpass");
    if (fs != nullptr) {
      // Push the same parsed catalog state deeper: this drives
      // hfs_dir_open_meta -> hfs_cat_traverse on the root node.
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
  }

  // Route 2: autodetect open. This makes tsk_fs_open_img_decrypt() iterate the
  // FS_OPENERS table (hfs_open called with test=1), a different path into the
  // same region than the reference harness's fixed FSTYPE open.
  {
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr)
        tsk_fs_dir_close(dir);
      fs->close(fs);
    }
  }

  img->close(img);
  return 0;
}