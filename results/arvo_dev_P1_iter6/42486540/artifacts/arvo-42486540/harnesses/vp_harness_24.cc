#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC bytes through the exact anchor path
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//   hfs_find_highest_inum -> hfs_cat_traverse
// using TSK_FS_TYPE_DETECT (autodetect), exactly as the reference harness
// maps bytes -> mem_open(data, size) -> tsk_fs_open_img(img, 0, FSTYPE).
//
// New route vs. earlier harnesses: after the anchored open, exercise the
// metadata-directory walk through tsk_fs_dir_open_meta on fuzzer-chosen inums
// (a different call sequence than fls), and drive the HFS inum fallback path
// (hfs_find_highest_inum) via file_open_meta on the highest inum.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference byte-to-API mapping EXACTLY: the whole buffer is the
  // raw filesystem image, opened at offset 0 in autodetect mode.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: same call as the reference harness (TSK_FS_TYPE_DETECT drives
  // the autodetect loop which reaches hfs_open -> hfs_find_highest_inum ->
  // hfs_cat_traverse). This reproduces the recorded PoC's path.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE: a route the reference harness (fls) does not take.
    // Drive the parsed filesystem through direct metadata-directory opens
    // and file-metadata opens on fuzzer-controlled inums. On HFS these
    // re-enter hfs_dir_open_meta / the catalog B-tree walk with the same
    // trusted, unvalidated catalog-header fields, exercising the inum
    // fallback arithmetic in hfs_find_highest_inum from a different caller.

    // Open the root directory metadata explicitly.
    TSK_FS_DIR *root_dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (root_dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(root_dir);
      size_t lim = n < 64 ? n : 64;
      for (size_t i = 0; i < lim; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(root_dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(root_dir);
    }

    // Carve a few candidate inums from the fuzz bytes and drive
    // tsk_fs_file_open_meta / tsk_fs_dir_open_meta with them. These feed the
    // same catalog traversal with attacker-influenced node indices.
    TSK_INUM_T candidates[4];
    candidates[0] = fs->first_inum;
    candidates[1] = fs->last_inum;
    candidates[2] = fs->root_inum;
    candidates[3] = 0;
    if (size >= 8) {
      uint64_t v = 0;
      for (int b = 0; b < 8; ++b)
        v = (v << 8) | data[b];
      candidates[3] = (TSK_INUM_T)v;
    }

    for (int c = 0; c < 4; ++c) {
      TSK_INUM_T inum = candidates[c];

      TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (file != nullptr)
        tsk_fs_file_close(file);

      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        size_t lim = n < 16 ? n : 16;
        for (size_t i = 0; i < lim; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}