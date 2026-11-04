#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: reach hfs_find_highest_inum -> hfs_cat_traverse through the public
// tsk_fs_open_img entry point, keeping the reference harness's byte-to-API
// mapping exactly (mem_open over the raw (data,size), then tsk_fs_open_img at
// offset 0 with autodetect).  We diverge from the reference by also driving the
// same opened filesystem through additional public entry points
// (tsk_fs_file_open_meta, tsk_fs_dir_open_meta) which route back into the
// catalog B-tree traversal via different callers (hfs_cat_get_record_offset /
// hfs_dir_open_meta), exercising the same unchecked node-offset assumption from
// call sites the inum-scan path does not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: exactly the reference harness mapping. Autodetect picks hfs_open
  // for an HFS+ signature, which calls hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Exploration 1: drive the catalog traversal through metadata lookup, a
    // different caller of hfs_cat_traverse (hfs_cat_get_record_offset) than the
    // highest-inum scan that the PoC exercised.
    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (file != nullptr)
      tsk_fs_file_close(file);

    // Exploration 2: directory traversal path (hfs_dir_open_meta) which iterates
    // leaf-node records through the same unchecked node-internal offsets.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr)
      tsk_fs_dir_close(dir);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}