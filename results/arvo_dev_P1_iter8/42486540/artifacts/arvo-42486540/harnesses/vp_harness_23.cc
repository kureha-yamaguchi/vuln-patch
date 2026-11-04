#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT) drives the raw image
// bytes through the whole auto-detect opener loop in tsk_fs_open_img_decrypt.
// The recorded PoC is an HFS+ image, so detection reaches hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse exactly as the reference harness
// did.  The fuzzer's mutations of the PoC can flip the volume magic so a
// different opener (NTFS/FAT/EXT/ISO9660/YAFFS2/APFS) consumes the bytes and
// walks its own on-disk structures, exercising the same "trust the header
// field as a size/count" assumption in a sibling opener.
//
// Divergence from the reference harness (new route, real work before the
// anchored crash): we additionally run a second TSK_FS_TYPE_DETECT open at a
// fuzz-controlled byte offset carved from the input, so the detect loop is
// re-entered against the same bytes starting from a different position.  This
// lets the fuzzer reach the openers' header parsers with the filesystem
// structures placed anywhere in the buffer, not only at offset 0.

static void run_detect(const uint8_t *data, size_t size, TSK_OFF_T offset) {
  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  try {
    img = mem_open(data, size);
  } catch (...) {
    return;
  }
  if (img == nullptr)
    return;

  try {
    // Same byte-to-API mapping as the reference harness: raw (data,size) is the
    // image, auto-detect selects the filesystem opener.
    fs = tsk_fs_open_img(img, offset, TSK_FS_TYPE_DETECT);
  } catch (...) {
    try { img->close(img); } catch (...) {}
    return;
  }

  if (fs != nullptr) {
    try {
      // Drive a little deeper so a detected (non-crashing on open) fs still
      // exercises traversal callbacks that reach hfs_cat_traverse via other
      // callers (dir open / meta lookup).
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
    } catch (...) {
      // fall through to cleanup
    }
    try { fs->close(fs); } catch (...) {}
  }

  try { img->close(img); } catch (...) {}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ANCHOR: feed the PoC bytes to the API exactly like the reference harness
  // (offset 0, auto-detect).  This reproduces the known path into
  // hfs_cat_traverse on the vulnerable build.
  run_detect(data, size, 0);

  // EXPLORE: re-run detection at a fuzz-controlled offset carved from the
  // trailing bytes, giving the detect loop a chance to parse the same bytes'
  // filesystem headers from a different starting position.  We do NOT clamp
  // the offset to a "safe" value beyond keeping it inside the buffer so the
  // image layer accepts it.
  if (size >= 4) {
    uint32_t raw = (uint32_t)data[size - 1] |
                   ((uint32_t)data[size - 2] << 8) |
                   ((uint32_t)data[size - 3] << 16) |
                   ((uint32_t)data[size - 4] << 24);
    TSK_OFF_T off = (TSK_OFF_T)(raw % size);
    if (off != 0)
      run_detect(data, size, off);
  }

  return 0;
}