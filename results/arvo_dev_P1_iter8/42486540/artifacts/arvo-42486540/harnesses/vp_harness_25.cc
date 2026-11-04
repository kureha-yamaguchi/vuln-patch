#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// The reference harness opens with a fixed FSTYPE. Here we drive the SAME raw
// (data,size) image through TSK_FS_TYPE_DETECT, which makes
// tsk_fs_open_img_decrypt run the full FS_OPENERS auto-detect loop
// (ntfs_open, fatfs_open, ext2fs_open, ffs_open, yaffs2_open, hfs_open,
// iso9660_open, apfs_open_auto_detect) against the very same bytes.
//
// The recorded PoC is an HFS+ image, so the detect loop still calls hfs_open
// -> hfs_find_highest_inum -> hfs_cat_traverse and reproduces the known crash
// on the vulnerable build. But because every opener is now exercised on the
// same buffer, the fuzzer's mutations of the PoC can flip the volume magic /
// boot-sector bytes so a DIFFERENT opener consumes the bytes and walks its own
// trusted-header structures -- a sibling of the same "trust the on-disk size/
// count field" root cause in another dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = nullptr;

  // Build the in-memory image exactly like the reference harness:
  // raw (data,size), no prefix, no re-encoding.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = nullptr;

  // New route: auto-detect instead of a fixed FS type. This enters
  // tsk_fs_open_img_decrypt's detection loop (every opener), which no accepted
  // harness exercises.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Drive the detected FS a little, mirroring the reference harness so the
    // same parsed state is pushed deeper on the fixed build.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    if (fs->close != nullptr)
      fs->close(fs);
  }

  // Second route into the same region with an explicit HFS detect type, so the
  // PoC still reaches hfs_open -> hfs_cat_traverse even if the detect loop
  // above found a second matching FS and bailed out (UNKTYPE).
  tsk_error_reset();
  TSK_FS_INFO *fs_hfs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs_hfs != nullptr) {
    tsk_fs_fls(fs_hfs, TSK_FS_FLS_FULL, fs_hfs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    if (fs_hfs->close != nullptr)
      fs_hfs->close(fs_hfs);
  }

  if (img->close != nullptr)
    img->close(img);

  return 0;
}