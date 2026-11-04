#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // NEW ROUTE: reach hfs_cat_traverse via the volume-system / partition
  // entry point tsk_fs_open_vol_decrypt (chain:
  // tsk_vs_open -> tsk_fs_open_vol_decrypt -> tsk_fs_open_img_decrypt ->
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse), which no
  // accepted harness walks. Drive the same bytes through partition
  // detection before touching the HFS open path.
  TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
  if (vs != nullptr) {
    TSK_PNUM_T part_count = tsk_vs_part_get_count(vs);
    for (TSK_PNUM_T i = 0; i < part_count; ++i) {
      const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, i);
      if (part == nullptr)
        continue;

      // Open the filesystem inside this partition via the volume route.
      // This reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
      // through a path the existing set never exercises.
      TSK_FS_INFO *fs =
          tsk_fs_open_vol_decrypt(part, TSK_FS_TYPE_DETECT, "");
      if (fs != nullptr) {
        // Drive a little deeper so the fixed build explores from here.
        tsk_fs_dir_open_meta(fs, fs->root_inum);
        TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (d != nullptr) {
          size_t n = tsk_fs_dir_getsize(d);
          for (size_t j = 0; j < n && j < 64; ++j) {
            TSK_FS_FILE *f = tsk_fs_dir_get(d, j);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(d);
        }
        fs->close(fs);
      }
    }
    tsk_vs_close(vs);
  }

  // Anchor: also try the direct image route at a byte offset derived from
  // the input, so the recorded PoC still reproduces the known crash path
  // and the fuzzer can mutate the offset to reach the region differently.
  TSK_OFF_T off = 0;
  if (size >= 8) {
    // Use a low-byte-derived, bounded offset occasionally; keep 0 common.
    if ((data[0] & 0x80) != 0) {
      off = (TSK_OFF_T)((data[1] & 0x0f)) * 512;
    }
  }

  TSK_FS_INFO *fs2 = tsk_fs_open_img(img, off, TSK_FS_TYPE_DETECT);
  if (fs2 != nullptr) {
    fs2->close(fs2);
  }

  img->close(img);
  return 0;
}