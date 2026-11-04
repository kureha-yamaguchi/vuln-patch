#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into the vulnerable region:
//   tsk_fs_open_img_decrypt(img, 0, type, pass)  -- a public entry point that
//   the reference harness (which only uses tsk_fs_open_img) never calls.
//
// We keep the reference harness's byte-to-API mapping exactly: the whole
// (data,size) buffer is handed to mem_open() and the filesystem is opened at
// offset 0. The recorded PoC therefore still reaches hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse unchanged.
//
// EXPLORATION: before the anchored auto-detect call we drive the SAME bytes
// through tsk_fs_open_img_decrypt with:
//   (a) an explicit TSK_FS_TYPE_HFS_DETECT type (skips the opener loop and
//       calls hfs_open directly via the ISHFS branch), and
//   (b) a fuzzer-controlled, NUL-terminated password string carved from the
//       tail of the input (the decrypt path no accepted harness exercises).
// This opens the tsk_fs_open_img_decrypt route and lets the fuzzer vary the
// catalog header/node fields of the HFS+ container that the root cause trusts.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool inited = false;
  if (!inited) {
    // Library needs no global init for this path; keep placeholder for parity.
    inited = true;
  }

  if (size == 0)
    return 0;

  // Carve a small password from the first byte so the decrypt path varies, but
  // do NOT consume bytes from the image: mem_open still sees the whole buffer,
  // preserving the PoC's exact byte-to-API mapping.
  unsigned passlen = (unsigned)(data[0] & 0x0f); // 0..15
  if ((size_t)passlen > size)
    passlen = (unsigned)size;

  char passbuf[16];
  memset(passbuf, 0, sizeof(passbuf));
  for (unsigned i = 0; i < passlen && i < sizeof(passbuf) - 1; ++i) {
    // derive printable password bytes from the tail of the input
    passbuf[i] = (char)(0x20 + (data[size - 1 - i] % 0x5f));
  }
  passbuf[sizeof(passbuf) - 1] = '\0';

  // ---- Route 1: explicit HFS detect type via the decrypt entry point ----
  // This forces the TSK_FS_TYPE_ISHFS branch of tsk_fs_open_img_decrypt, which
  // calls hfs_open directly (test=0), a code path distinct from auto-detect.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs =
          tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_HFS_DETECT, passbuf);
      if (fs != nullptr) {
        // Drive a little deeper so the fixed build explores past the open.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
          size_t n = tsk_fs_dir_getsize(dir);
          for (size_t i = 0; i < n && i < 64; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(dir);
        }
        fs->close(fs);
      }
      img->close(img);
    }
  }

  // ---- Route 2: auto-detect via the decrypt entry point (anchors the PoC) ----
  // Same bytes, same offset 0, same whole-buffer mapping as the reference
  // harness; the only difference is we go through tsk_fs_open_img_decrypt with a
  // fuzzer-controlled password rather than the fixed "" of tsk_fs_open_img.
  // This reproduces the PoC's path into hfs_cat_traverse while still opening a
  // new public entry route.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
      return 0;

    TSK_FS_INFO *fs =
        tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_DETECT, passbuf);
    if (fs != nullptr) {
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
      fs->close(fs);
    }
    img->close(img);
  }

  return 0;
}