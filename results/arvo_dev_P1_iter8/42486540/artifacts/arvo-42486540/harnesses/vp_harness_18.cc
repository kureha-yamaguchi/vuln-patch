#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect loop.
//
// Anchor: feed the raw (data,size) bytes to tsk_fs_open_img(img, 0,
// TSK_FS_TYPE_DETECT) EXACTLY the way the reference harness builds its image
// (mem_open over the whole buffer, no prefix, no re-encoding). With DETECT the
// library runs the full FS_OPENERS loop -- a route the reference harness (which
// pins a single FSTYPE) never takes. The recorded PoC still reaches hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse, while the fuzzer's mutations of the
// leading magic bytes can divert the same bytes into a sibling opener
// (ntfs_open / fatfs_open / ext2fs_open / iso9660_open / ...), each of which
// makes the same "trust the on-disk header size/count" assumption on its own
// structures.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = nullptr;

  // Build the in-memory image exactly like the reference harness.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // New route: auto-detect open drives the FS_OPENERS loop in
  // tsk_fs_open_img_decrypt. The PoC bytes reach hfs_open here; mutated inputs
  // can flip the magic so a different opener consumes the same bytes.
  TSK_FS_INFO *fs = nullptr;
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    img->close(img);
    return 0;
  }

  if (fs != nullptr) {
    // Exercise the opened filesystem a little (whatever dialect won detection),
    // then release only what we own.
    try {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t cnt = tsk_fs_dir_getsize(dir);
        for (size_t i = 0; i < cnt && i < 64; ++i) {
          TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
          if (file != nullptr)
            tsk_fs_file_close(file);
        }
        tsk_fs_dir_close(dir);
      }
    } catch (...) {
      // fall through to close
    }
    fs->close(fs);
  }

  img->close(img);
  return 0;
}