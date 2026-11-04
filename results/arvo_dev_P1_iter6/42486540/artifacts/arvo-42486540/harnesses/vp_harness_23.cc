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

  // Exact same bytes-to-API mapping as the reference harness: the whole
  // (data,size) buffer is the image, opened at offset 0 with autodetect.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: identical to the reference harness. This drives the PoC bytes
  // through tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse (the recorded crash site).
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE: open metadata directories directly (a route the reference
    // harness, which only calls tsk_fs_fls on root_inum, does not take).
    // Walk a range of inode addresses carved from the fuzz bytes so the
    // same trusted-header catalog arithmetic is exercised through the
    // directory-enumeration path (hfs_dir_open_meta) and the metadata
    // open path (tsk_fs_file_open_meta).

    // Carve a starting inode from the tail of the input (do not disturb
    // the image bytes themselves; mem_open already copied/owns them).
    TSK_INUM_T start = fs->root_inum;
    if (size >= 4) {
      uint32_t v = (uint32_t)data[size - 1] |
                   ((uint32_t)data[size - 2] << 8) |
                   ((uint32_t)data[size - 3] << 16) |
                   ((uint32_t)data[size - 4] << 24);
      start = (TSK_INUM_T)v;
    }

    // Probe a handful of metadata-directory openings. These all re-enter
    // the catalog B-tree walk (hfs_dir_open_meta -> hfs_cat_traverse)
    // with attacker-influenced inode numbers, giving the fuzzer a second
    // way to violate the trusted nodesize/record-offset assumptions.
    TSK_INUM_T probes[6];
    probes[0] = fs->root_inum;
    probes[1] = fs->first_inum;
    probes[2] = fs->last_inum;
    probes[3] = start;
    probes[4] = start + 1;
    probes[5] = (fs->last_inum >= 1) ? (fs->last_inum - 1) : 0;

    for (int i = 0; i < 6; ++i) {
      TSK_INUM_T addr = probes[i];
      if (addr < fs->first_inum || addr > fs->last_inum)
        continue;

      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 64) n = 64;  // keep per-input work small/fast
        for (size_t j = 0; j < n; ++j) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }

      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    // Keep the reference traversal too, so the anchored catalog walk is
    // definitely exercised on the vulnerable build.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}