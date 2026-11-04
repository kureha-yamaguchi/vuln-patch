#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// This harness opens a NEW ROUTE into hfs_cat_traverse that no accepted
// harness walks:  the directory-enumeration entry point.
//
// The reference harness drives the raw PoC bytes through
//     tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT) -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// and that is exactly the byte-to-API mapping the recorded PoC was shaped for,
// so we PRESERVE it VERBATIM: mem_open(data,size) then
//     tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT)
// is the first thing we do.  The PoC crashes there on the vulnerable build,
// re-anchoring the fuzzer on the catalog traversal.
//
// On the FIXED build (where the open-time traversal is hardened), hfs_open
// returns a live TSK_FS_INFO*, and we then drive the SAME image through a
// DIFFERENT public entry into the same region:
//     tsk_fs_dir_open_meta(fs, addr)  -> hfs_dir_open_meta -> hfs_cat_traverse
// for a range of catalog-node-ids carved from the fuzz bytes.  That path
// (hfs_dir_open_meta, tsk_fs_dir_open_meta, tsk_fs_dir_getsize, tsk_fs_dir_get)
// re-walks the same unchecked record-offset / key-length arithmetic from the
// catalog-lookup side rather than the highest-inum side, so it exercises the
// H2/H3 sibling sites which the open-time fix may not cover.

static void init_once() {
  static bool done = false;
  if (!done) {
    done = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();

  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ---- ANCHOR: identical byte-to-API mapping as the reference harness ----
  // The recorded PoC crashes here (hfs_open -> hfs_find_highest_inum ->
  // hfs_cat_traverse) on the vulnerable build.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // ---- EXPLORE: a NEW route into hfs_cat_traverse via directory walk ----
    // Walk a range of catalog node ids / inums carved from the fuzz bytes so
    // that the fuzzer can steer directory lookups through the same unchecked
    // catalog B-tree node parsing (hfs_dir_open_meta -> hfs_cat_traverse).

    // Start with the root inum (always valid), then drive attacker-controlled
    // inums from the tail bytes.
    TSK_INUM_T inums[8];
    size_t ninum = 0;
    inums[ninum++] = fs->root_inum;

    // Carve up to 7 more inums from the end of the buffer (don't clamp to
    // "safe" values — give the fuzzer the whole range).
    const uint8_t *p = data + size;
    for (int i = 0; i < 7 && (size_t)(p - data) >= 4; ++i) {
      p -= 4;
      TSK_INUM_T v = (TSK_INUM_T)p[0] | ((TSK_INUM_T)p[1] << 8) |
                     ((TSK_INUM_T)p[2] << 16) | ((TSK_INUM_T)p[3] << 24);
      inums[ninum++] = v;
    }

    for (size_t i = 0; i < ninum; ++i) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inums[i]);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound the per-input work so the fuzzer stays fast.
        if (n > 4096)
          n = 4096;
        for (size_t j = 0; j < n; ++j) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
          if (f != nullptr) {
            tsk_fs_file_close(f);
          }
        }
        tsk_fs_dir_close(dir);
      } else {
        tsk_error_reset();
      }
    }

    // Also exercise the metadata open path for the same carved addresses, a
    // distinct consumer of the catalog traversal arithmetic.
    for (size_t i = 0; i < ninum; ++i) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inums[i]);
      if (f != nullptr) {
        tsk_fs_file_close(f);
      } else {
        tsk_error_reset();
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}