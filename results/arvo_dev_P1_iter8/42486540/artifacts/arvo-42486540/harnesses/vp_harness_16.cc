#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: drive the recorded PoC bytes into tsk_fs_open_img_decrypt via the
// public tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT) auto-detect path.
//
// The reference harness feeds (data,size) straight to mem_open() and then
// tsk_fs_open_img(img, 0, FSTYPE). FSTYPE in the HFS target is
// TSK_FS_TYPE_HFS_DETECT. To preserve the exact byte-to-API mapping that makes
// the recorded PoC a valid crashing seed, we keep the identical construction
// (mem_open over the raw bytes, open at offset 0) but we ANCHOR with the broad
// auto-detect type TSK_FS_TYPE_DETECT. This still reaches hfs_open with the
// same bytes (the PoC's HFS+ magic survives auto-detect), while the fuzzer's
// mutations of the leading magic/boot-sector bytes can flip detection to a
// sibling opener (ntfs_open / fatfs_open / ext2fs_open / iso9660_open /
// yaffs2_open / ffs_open / apfs), each of which walks its own on-disk
// structures making the same "header field is a trustworthy size/count"
// assumption. We do NOT re-implement the opener table — we let
// tsk_fs_open_img_decrypt's own FS_OPENERS loop choose the opener.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Build the in-memory image from the raw fuzz bytes, exactly as the
  // reference harness does (no length prefix, no re-encoding, offset 0).
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ROUTE 1 (new): full auto-detect. This drives the same bytes through
  // tsk_fs_open_img_decrypt's FS_OPENERS loop, letting a mutated magic select
  // a different dialect's opener (NTFS/FAT/EXT/ISO9660/YAFFS2/FFS/APFS/HFS).
  // Each opener parses attacker-controlled header fields; a sibling of the
  // hfs_cat_traverse overflow may live in any of them, reached from here.
  {
    TSK_FS_INFO *fs = nullptr;
    try {
      fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    } catch (...) {
      fs = nullptr;
    }
    if (fs != nullptr) {
      // Exercise the detected FS a little, then release what we own.
      try {
        TSK_FS_FILE *file =
            tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
        if (file != nullptr)
          tsk_fs_file_close(file);
      } catch (...) {
        // swallow
      }
      try {
        fs->close(fs);
      } catch (...) {
        // swallow
      }
    }
  }

  // ROUTE 2 (anchor): explicitly request HFS detection so the recorded PoC
  // reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse on the
  // identical byte mapping the reference harness used, guaranteeing the seed
  // still exercises the known site when auto-detect picked a sibling opener
  // instead.
  {
    TSK_FS_INFO *fs2 = nullptr;
    try {
      fs2 = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    } catch (...) {
      fs2 = nullptr;
    }
    if (fs2 != nullptr) {
      try {
        fs2->close(fs2);
      } catch (...) {
        // swallow
      }
    }
  }

  img->close(img);
  return 0;
}