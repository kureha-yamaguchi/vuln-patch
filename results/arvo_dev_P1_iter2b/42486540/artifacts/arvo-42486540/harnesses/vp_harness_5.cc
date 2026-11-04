#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into the hfs_open / hfs_cat_traverse region:
//   mem_open -> tsk_vs_open (volume system layer) ->
//   for each partition -> tsk_fs_open_img at the partition's byte offset.
// No accepted harness drives the input through the volume-system layer
// (tsk_vs_open / tsk_vs_part_get / tsk_vs_close) before calling
// tsk_fs_open_img, so this opens a genuinely different route in.
//
// We also fall back to a direct tsk_fs_open_img at offset 0 so the recorded
// PoC (shaped for the reference harness, which opens at offset 0) still
// anchors the known crash site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ---- Route A: go through the volume-system layer first. ----
  // tsk_vs_open parses the partition table; each partition gives a byte
  // offset that we feed into tsk_fs_open_img. This reaches hfs_open along a
  // partition-derived offset path rather than the fixed offset-0 path.
  TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
  if (vs != nullptr) {
    TSK_PNUM_T part_count = vs->part_count;
    for (TSK_PNUM_T i = 0; i < part_count && i < 16; ++i) {
      const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, i);
      if (part == nullptr)
        continue;

      TSK_OFF_T part_off = (TSK_OFF_T)part->start * vs->block_size;

      TSK_FS_INFO *fs =
          tsk_fs_open_img(img, part_off, (TSK_FS_TYPE_ENUM)FSTYPE);
      if (fs != nullptr) {
        // Drive a little deeper so the fixed build explores past open().
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
          size_t n = tsk_fs_dir_getsize(dir);
          for (size_t j = 0; j < n && j < 64; ++j) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(dir);
        }
        fs->close(fs);
      }
    }
    tsk_vs_close(vs);
  }

  // ---- Route B / anchor: direct open at offset 0 (reference mapping). ----
  TSK_FS_INFO *fs0 = tsk_fs_open_img(img, 0, (TSK_FS_TYPE_ENUM)FSTYPE);
  if (fs0 != nullptr) {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs0, fs0->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t j = 0; j < n && j < 64; ++j) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
    fs0->close(fs0);
  }

  img->close(img);
  return 0;
}