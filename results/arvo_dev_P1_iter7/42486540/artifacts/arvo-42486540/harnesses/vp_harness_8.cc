#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the recorded PoC bytes into tsk_fs_open_img EXACTLY as the
// reference harness does (same byte-to-API mapping, no prefix consumed,
// no re-encoding), so the catalog B-tree traversal in hfs_cat_traverse /
// hfs_find_highest_inum runs on the untrusted node bytes.
//
// New route: after the anchored open, we exercise hfs_dir_open_meta via the
// public tsk_fs_dir_open_meta on a RANGE of inum values carved from the
// end of the fuzz input, instead of only the fls-style root-inum walk.
// This drives the same catalog nodes through a second caller of
// hfs_cat_traverse (metadata/directory lookup) that the inum-scan path does
// not exercise, letting the fuzzer reach the same unchecked record-offset
// assumption along a different call chain.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) ANCHOR: feed (data,size) to the image exactly like the reference
  //    harness, so the recorded PoC remains a valid seed that reaches the
  //    vulnerable catalog traversal immediately on the vulnerable build.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Carve exploration inum values from the TAIL of the input so the PoC's
  // leading header/catalog bytes (which drive hfs_open and the traversal)
  // are left untouched. libFuzzer mutations vary both regions.
  TSK_INUM_T probe_inum = 0;
  if (size >= 4) {
    const uint8_t *tail = data + size - 4;
    probe_inum = ((TSK_INUM_T)tail[0] << 24) |
                 ((TSK_INUM_T)tail[1] << 16) |
                 ((TSK_INUM_T)tail[2] << 8) |
                 ((TSK_INUM_T)tail[3]);
  }

  // Same open the reference harness performs (auto-detect selects hfs_open
  // for HFS+ signature images); this is where the PoC crashes.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // NEW ROUTE: directory-open path into hfs_cat_traverse (H2-style caller)
    // driven on a fuzz-controlled inum, before we touch the fls path.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, probe_inum);
    if (dir != nullptr)
      tsk_fs_dir_close(dir);

    // Also drive the catalog traversal through the root inum via the
    // metadata-file open path (another caller of hfs_cat_traverse).
    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (file != nullptr)
      tsk_fs_file_close(file);

    // And through a fuzz-chosen metadata inum.
    TSK_FS_FILE *file2 = tsk_fs_file_open_meta(fs, nullptr, probe_inum);
    if (file2 != nullptr)
      tsk_fs_file_close(file2);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}