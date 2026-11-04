#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Drive the HFS catalog btree traversal (hfs_cat_traverse) through a DIFFERENT
// caller chain than the known PoC: instead of only relying on
// hfs_find_highest_inum (invoked from hfs_open), we re-enter the catalog btree
// via tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse and via
// tsk_fs_path2inum -> hfs_cat_get_record_offset -> hfs_cat_traverse.
// Same root cause (unchecked node/record offsets against the allocated node
// buffer), new routes into the region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16)
    return 0;

  // Carve a couple of selector bytes from the tail so mutations can steer
  // which inode / path we probe, while the bulk of the bytes (the image) stay
  // aligned with the recorded PoC's bytes-to-image mapping.
  TSK_INUM_T probe_inum =
      (TSK_INUM_T)data[size - 1] ^ ((TSK_INUM_T)data[size - 2] << 8);

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open explicitly as an HFS-detect filesystem. This takes the ISHFS branch
  // of tsk_fs_open_img_decrypt directly, exercising hfs_open (and its
  // hfs_find_highest_inum -> hfs_cat_traverse call) on the anchored bytes.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // Route 1: re-enter the catalog btree through the directory metadata path.
    // hfs_dir_open_meta is a distinct caller of hfs_cat_traverse that no
    // accepted harness reaches.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Bound the walk so we don't time out on huge directory counts.
      if (n > 256)
        n = 256;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Route 2: open an arbitrary fuzz-selected inode's directory metadata.
    // Drives the catalog traversal with a needle that is not the root,
    // reaching hfs_cat_get_record_offset -> hfs_cat_traverse with attacker-
    // influenced keys.
    TSK_FS_DIR *dir2 = tsk_fs_dir_open_meta(fs, probe_inum);
    if (dir2 != nullptr)
      tsk_fs_dir_close(dir2);

    // Route 3: path resolution also walks the catalog btree via
    // hfs_cat_get_record_offset. Build a NUL-terminated path from some of the
    // fuzz bytes (never assume data is terminated).
    size_t pathlen = (size - 1 < 64) ? (size - 1) : 64;
    char *path = (char *)malloc(pathlen + 2);
    if (path != nullptr) {
      path[0] = '/';
      for (size_t i = 0; i < pathlen; ++i) {
        unsigned char c = data[i];
        // keep it a plausible path component; avoid embedded NULs
        path[i + 1] = (c == 0) ? '_' : (char)c;
      }
      path[pathlen + 1] = '\0';

      TSK_INUM_T result = 0;
      tsk_fs_path2inum(fs, path, &result, nullptr);
      free(path);
    }

    // Route 4: open the metadata directly for a fuzz-selected inode, which
    // flows into tsk_fs_file_open_meta and (for HFS) catalog lookups.
    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, probe_inum);
    if (mf != nullptr)
      tsk_fs_file_close(mf);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}