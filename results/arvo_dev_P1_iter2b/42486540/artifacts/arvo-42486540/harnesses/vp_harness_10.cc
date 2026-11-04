#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS_DETECT
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's exact byte-to-API mapping: the whole
  // (data, size) blob is the raw disk image.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // NEW ROUTE 1: enter the region through tsk_fs_open_img_decrypt with a
  // non-empty password argument. tsk_fs_open_img() in the reference harness
  // hard-codes "", so this walks the decrypt path's HFS opener branch
  // (TSK_FS_TYPE_ISHFS(a_ftype)) differently, and no accepted harness calls
  // tsk_fs_open_img_decrypt.
  TSK_FS_INFO *fs =
      tsk_fs_open_img_decrypt(img, 0, FSTYPE, "fuzzpw");

  if (fs != nullptr) {
    // Drive the same parsed HFS state into hfs_cat_traverse along the
    // hfs_dir_open_meta / hfs_cat_get_record_offset route-in rather than the
    // hfs_find_highest_inum route that the open path itself took. We vary the
    // target inode across a small range taken from the fuzzed bytes so the
    // mutator can steer the directory-metadata lookup, which internally
    // resolves catalog records via hfs_cat_get_record_offset -> hfs_cat_traverse.
    TSK_INUM_T base = fs->root_inum;

    // Derive a few candidate inums from the input to broaden the catalog walk.
    uint64_t seed = 0;
    for (size_t i = 0; i < size && i < 8; ++i)
      seed = (seed << 8) | data[i];

    TSK_INUM_T candidates[4];
    candidates[0] = base;
    candidates[1] = fs->first_inum;
    candidates[2] = (TSK_INUM_T)(base + (seed & 0x7f));
    candidates[3] = fs->last_inum;

    for (int i = 0; i < 4; ++i) {
      TSK_INUM_T addr = candidates[i];
      if (addr < fs->first_inum || addr > fs->last_inum)
        continue;

      // tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_* : a distinct
      // entry into the catalog B-tree traversal region.
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        for (size_t j = 0; j < n && j < 32; ++j) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }

      // Also reach the catalog traversal through file metadata resolution,
      // another route-in distinct from the directory walk.
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}