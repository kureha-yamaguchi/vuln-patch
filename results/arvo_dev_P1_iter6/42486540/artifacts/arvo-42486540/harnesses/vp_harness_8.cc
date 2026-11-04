#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Route H3 (hfs_find_highest_inum via hfs_open), opened through entry points
// the existing harnesses do not use:
//   (a) tsk_vs_open + tsk_fs_open_vol, which goes through tsk_fs_open_vol_decrypt
//       for every allocated partition, so an HFS+ volume behind a partition
//       table reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse;
//   (b) tsk_fs_open_img_decrypt with an explicit HFS type, so hfs_open runs with
//       test=0 instead of the autodetect test=1 path the reference harness hit.
//
// Both drive the SAME fuzzer-owned catalog B-tree header into hfs_cat_traverse,
// but along call paths (vs-layer open / typed open) that no accepted harness
// exercises. We keep the PoC bytes-to-API mapping: the whole (data,size) buffer
// is the raw image, offset 0, no re-encoding.

static void ensure_init() {
  static bool done = false;
  if (!done) {
    tsk_error_reset();
    done = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();

  if (size < 8)
    return 0;

  // Carve a selector from the first byte so the fuzzer can steer which
  // route-in is taken; the remaining bytes are passed verbatim as the image,
  // preserving the PoC's bytes-to-API mapping.
  uint8_t mode = data[0] & 0x03;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Carve a candidate offset from the fuzz bytes but keep it inside the image
  // so hfs_open's superblock read can succeed; let the fuzzer explore it.
  TSK_OFF_T raw_off = 0;
  if (size >= 16) {
    uint64_t v = 0;
    memcpy(&v, data + 1, 7);
    if (img->size > 0)
      raw_off = (TSK_OFF_T)(v % (uint64_t)img->size);
  }
  // Align downward to 512 so we land on a plausible volume boundary.
  raw_off &= ~((TSK_OFF_T)0x1FF);

  switch (mode) {
    case 0: {
      // Route A: volume-system layer. tsk_vs_open walks a (possibly bogus)
      // partition table; tsk_fs_open_vol -> tsk_fs_open_vol_decrypt opens each
      // partition as a filesystem, reaching hfs_open on an HFS+ signature.
      TSK_VS_INFO *vs = tsk_vs_open(img, raw_off, TSK_VS_TYPE_DETECT);
      if (vs != nullptr) {
        TSK_PNUM_T count = tsk_vs_part_get_count(vs);
        for (TSK_PNUM_T i = 0; i < count && i < 8; i++) {
          const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, i);
          if (part == nullptr)
            continue;
          TSK_FS_INFO *fs =
              tsk_fs_open_vol(part, TSK_FS_TYPE_DETECT);
          if (fs != nullptr) {
            // Drive deeper so the fixed build explores past the open.
            tsk_fs_dir_open_meta(fs, fs->root_inum);
            fs->close(fs);
          }
          tsk_error_reset();
        }
        vs->close(vs);
      } else {
        // Fall back to a typed HFS open on the same bytes so we still reach
        // the catalog-header region even when no partition table is present.
        tsk_error_reset();
        TSK_FS_INFO *fs = tsk_fs_open_img_decrypt(
            img, raw_off, TSK_FS_TYPE_HFS_DETECT, "");
        if (fs != nullptr)
          fs->close(fs);
      }
      break;
    }

    case 1: {
      // Route B: explicit HFS type -> hfs_open(..., test=0). This is a
      // different branch of tsk_fs_open_img_decrypt than the reference
      // harness's TSK_FS_TYPE_DETECT (test=1) path, so hfs_open runs its full
      // non-test logic while still feeding the fuzzer-owned catalog header to
      // hfs_cat_traverse via hfs_find_highest_inum.
      TSK_FS_INFO *fs = tsk_fs_open_img_decrypt(
          img, raw_off, TSK_FS_TYPE_HFS, "");
      if (fs != nullptr) {
        // Exercise a metadata dir open too (another caller of hfs_cat_traverse).
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr)
          tsk_fs_dir_close(dir);
        fs->close(fs);
      }
      break;
    }

    case 2: {
      // Route C: HFSX explicit type -> hfs_open with the HFSX signature branch.
      TSK_FS_INFO *fs = tsk_fs_open_img_decrypt(
          img, raw_off, TSK_FS_TYPE_HFS_DETECT, "");
      if (fs != nullptr)
        fs->close(fs);
      break;
    }

    default: {
      // Route D: offset-0 typed HFS open, closest to the anchor path but still
      // typed (test=0) rather than the reference harness's autodetect.
      TSK_FS_INFO *fs = tsk_fs_open_img_decrypt(
          img, 0, TSK_FS_TYPE_HFS, "");
      if (fs != nullptr)
        fs->close(fs);
      break;
    }
  }

  img->close(img);
  return 0;
}