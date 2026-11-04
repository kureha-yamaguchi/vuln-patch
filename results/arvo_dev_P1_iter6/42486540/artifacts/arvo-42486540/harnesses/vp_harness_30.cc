#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC bytes through the exact anchor path
// tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse, with autodetect so the
// fuzzer owns the whole superblock+catalog image.  Then, if the open
// succeeds (fixed build / non-crashing mutation), take a NEW route into
// the region that no accepted harness exercises: a path2inum lookup,
// which re-enters the catalog B-tree walk (hfs_dir_open_meta ->
// hfs_cat_traverse) through a different public entry point.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
  // (data,size) buffer is the raw image, opened via the in-memory image.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor path: autodetect open feeds the PoC bytes straight into
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // --- NEW ROUTE around the anchor ------------------------------------
    // tsk_fs_path2inum re-enters the catalog B-tree traversal through a
    // different public entry point (hfs_dir_open_meta -> hfs_cat_traverse),
    // which trusts the same unvalidated catalog-header fields.  Drive the
    // same fuzzed image through it before returning.
    TSK_INUM_T result_inum = 0;
    tsk_fs_path2inum(fs, "/", &result_inum, nullptr);

    // Also open the root directory meta, another path that walks the
    // catalog tree, exercising hfs_dir_open_meta on fuzzer-chosen inums.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Keep per-input work bounded.
      if (n > 64)
        n = 64;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Open a file by its meta address derived from the fuzz bytes, which
    // again walks the catalog records (hfs_cat_get_record_offset path).
    if (size >= 4) {
      TSK_INUM_T addr =
          (TSK_INUM_T)data[0] | ((TSK_INUM_T)data[1] << 8) |
          ((TSK_INUM_T)data[2] << 16) | ((TSK_INUM_T)data[3] << 24);
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}