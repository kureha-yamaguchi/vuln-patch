#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// Anchor: feed (data,size) to mem_open and tsk_fs_open_img(img, 0, DETECT)
// EXACTLY the way the reference harness does, so the recorded PoC still
// reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// Explore: by using TSK_FS_TYPE_DETECT instead of a fixed FSTYPE, the
// auto-detect loop in tsk_fs_open_img_decrypt runs *every* opener
// (ntfs_open / fatfs_open / ext2fs_open / ffs_open / yaffs2_open /
// hfs_open / iso9660_open / apfs). A mutation of the PoC that flips the
// leading magic bytes makes a different opener consume the same bytes and
// walk its own on-disk structures (sibling header-trust bugs). We do not
// re-implement the opener list; we let the library's own detect path run.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  // 1) Build the in-memory image exactly as the reference harness.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // 2) Anchored call: SAME bytes, SAME offset. Use DETECT so the whole
  //    opener table in tsk_fs_open_img_decrypt is exercised (the H7 route),
  //    not just HFS. This is the new route: no accepted harness drives the
  //    auto-detect loop across all dialects on these bytes.
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    img->close(img);
    return 0;
  }

  if (fs != nullptr) {
    // 3) Drive deeper, as the reference harness does, so on the FIXED build
    //    the detected filesystem is actually walked.
    try {
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    } catch (...) {
      // fall through to cleanup
    }

    try {
      fs->close(fs);
    } catch (...) {
    }
    fs = nullptr;
  }

  img->close(img);
  return 0;
}