#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC bytes
  // are the raw image, fed whole to mem_open, then opened with autodetect
  // (TSK_FS_TYPE_DETECT) at offset 0 -- this is the path that reaches
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: same open call the reference harness makes (autodetect).
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // EXPLORE (H2): drive the same parsed HFS+ catalog state through the
    // directory-walk path, re-entering hfs_cat_traverse via hfs_dir_open_meta
    // with the leaf-finding callback -- a route the reference fls walk does
    // not necessarily take the same way.

    // Open the root directory metadata directly.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Cap the per-input work so the fuzzer stays fast.
      if (n > 4096)
        n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
        if (file != nullptr) {
          // Touch the attribute list, which re-enters the catalog B-tree
          // traversal machinery for each entry.
          int na = tsk_fs_file_attr_getsize(file);
          for (int a = 0; a < na; ++a) {
            (void) tsk_fs_file_attr_get_idx(file, a);
          }
          tsk_fs_file_close(file);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Also exercise an explicit meta-open on a few low inode numbers, which
    // drives hfs_cat_traverse through the key-search callback path
    // (hfs_cat_get_record_offset) for CNIDs not necessarily on the main walk.
    for (TSK_INUM_T inum = fs->first_inum;
         inum <= fs->first_inum + 8 && inum <= fs->last_inum; ++inum) {
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}