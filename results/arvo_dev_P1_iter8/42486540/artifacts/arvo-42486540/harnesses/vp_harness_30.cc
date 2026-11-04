#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the raw image bytes through the auto-detect FS opener loop
// in tsk_fs_open_img_decrypt().  The reference harness pins FSTYPE to a single
// value; here we force TSK_FS_TYPE_DETECT so that the whole FS_OPENERS table
// (NTFS, FAT, EXT, UFS, YAFFS2, HFS, ISO9660, APFS) consumes the same PoC
// bytes.  The HFS opener still reaches hfs_cat_traverse exactly as the PoC
// intends (anchor), while the fuzzer's mutations can flip the leading
// magic/boot-sector bytes so a *different* opener walks its own trusted
// header fields (sibling bugs of the "trust the header size/count" class).
//
// Byte-to-API mapping is kept identical to the reference harness: raw
// (data,size) is handed to mem_open() and then straight into
// tsk_fs_open_img() with no prefix, no re-encoding, no length word.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  try {
    img = mem_open(data, size);
    if (img == nullptr)
      return 0;

    // Anchor + explore: auto-detect runs every opener on the same bytes.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
      // Drive the detected FS a little deeper, as the reference harness does,
      // so on the fixed build the new route keeps exploring.
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
      fs->close(fs);
      fs = nullptr;
    }

    img->close(img);
    img = nullptr;
  } catch (...) {
    return 0;
  }

  return 0;
}