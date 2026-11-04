#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC through the exact anchor path
//   mem_open(data,size) -> tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT)
//     -> tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum
//     -> hfs_cat_traverse  (crash site)
//
// The reference harness passes (data,size) straight to mem_open and then
// tsk_fs_open_img(img, 0, FSTYPE). We keep that mapping byte-for-byte for the
// PoC and simply use TSK_FS_TYPE_DETECT so the HFS opener is reached via
// autodetect (same open chain as the PoC, same catalog-header trust bug).
//
// NEW ROUTE: after (or instead of) the generic fls walk, we exercise the
// directory-enumeration entry point tsk_fs_dir_open_meta / tsk_fs_file_open_meta
// against the same opened filesystem, which re-enters hfs_cat_traverse through
// hfs_dir_open_meta -- a project function not used by the reference harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: identical byte-to-API mapping as the reference harness, but via
  // autodetect so the HFS opener (and thus hfs_find_highest_inum ->
  // hfs_cat_traverse) is reached without a user-chosen type.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Route explored by reference harness, kept so the PoC still reaches the
    // same site immediately on the vulnerable build.
    // (hfs_open already called hfs_find_highest_inum -> hfs_cat_traverse here.)

    // NEW ROUTE: drive directory enumeration, which re-enters the catalog
    // B-tree walk via hfs_dir_open_meta -> hfs_cat_traverse on inums carved
    // from the fuzz bytes (give libFuzzer the whole range, do not clamp).
    TSK_INUM_T inum = fs->root_inum;
    if (size >= 4) {
      uint32_t raw = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                     ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
      inum = (TSK_INUM_T)raw;
    }

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n && i < 64; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also open the root directory inum directly through the metadata path.
    TSK_FS_DIR *root = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (root != nullptr)
      tsk_fs_dir_close(root);

    // And exercise the full recursive walk the reference harness uses, so the
    // fixed build still explores from here after the anchored crash is gone.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}